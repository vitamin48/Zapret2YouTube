from __future__ import annotations

import logging
import sys
import time

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt

from bench.auto_picker import pick_best_strategy
from bench.blockcheck import run_blockcheck2_for_youtube
from bench.circular import test_circular_strategy
from bench.tester import check_system_dns
from config.settings import (
    APP_DIR,
    MAIN_LOG_FILE,
    RUNTIME_DOMAINS_FILE,
    RUNTIME_STRATEGIES_FILE,
    WINWS2_DEBUG_LOG,
    is_admin,
    load_state,
    relaunch_as_admin,
    save_state,
    setup_logging,
    shutdown_logging,
)
from core.engine import Winws2Engine
from core.process_guard import check_competitors
from core.security_check import (
    SecurityStatus,
    add_defender_exclusion,
    get_security_status,
    open_smart_app_control_settings,
)
from core.service import (
    complete_uninstall,
    get_service_status,
    install_or_update_service,
    stop_and_delete_service,
)
from core.updater import (
    BundlePaths,
    check_and_update_bundle,
    check_and_update_deno,
    sync_runtime_configs,
)

console = Console()
logger = logging.getLogger(__name__)


def ensure_no_competitors(allow_own_service: bool = False) -> bool:
    _, own_running, _ = get_service_status()
    report = check_competitors(own_winws2_running=(own_running and allow_own_service))
    if not report.has_conflicts:
        return True

    console.print("\n[bold red]ОБНАРУЖЕНЫ КОНКУРИРУЮЩИЕ ПРОЦЕССЫ / СЛУЖБЫ ОБХОДА DPI![/bold red]")
    console.print(
        "[yellow]Завершите их самостоятельно перед продолжением (автоматическое закрытие отключено):[/yellow]")
    for pid, name, exe in report.processes:
        console.print(f"  • Процесс: [bold]{name}[/bold] (PID {pid}) — {exe}")
    for svc_name, svc_disp in report.services:
        console.print(f"  • Служба:  [bold]{svc_name}[/bold] ({svc_disp})")
    if report.windivert_busy_by_other:
        console.print("  • Драйвер [bold]WinDivert[/bold] сейчас активен и занят другой программой.")

    console.print("\nЗакройте указанные программы/службы и выберите пункт меню заново.")
    return False


def ensure_sac_allows_execution(sec: SecurityStatus) -> bool:
    if not sec.sac_blocking:
        return True
    console.print(
        "\n[bold red]ВНИМАНИЕ: Включён Smart App Control (Интеллектуальное управление приложениями)![/bold red]")
    console.print(
        "[yellow]Windows 11 заблокирует запуск winws2.exe и deno.exe, пока Smart App Control не выключен.[/yellow]")
    if Confirm.ask("Открыть настройки Smart App Control в Безопасности Windows?", default=True):
        open_smart_app_control_settings()
    return Confirm.ask("Всё равно попытаться продолжить?", default=False)


def handle_security_menu() -> SecurityStatus:
    sec = get_security_status()
    console.print("\n" + "-" * 62)
    console.print("[bold cyan]Проверка защиты Windows:[/bold cyan]")
    sac_color = "red" if sec.sac_blocking else ("green" if sec.sac_state == 0 else "yellow")
    console.print(f"  Smart App Control        : [{sac_color}]{sec.sac_label}[/{sac_color}]")
    if sec.defender_enabled is not None:
        rt_txt = "Включена" if sec.defender_realtime else "Выключена"
        ex_txt = "[green]В исключениях[/green]" if sec.app_dir_excluded else "[yellow]НЕ в исключениях[/yellow]"
        console.print(f"  Защитник Windows (RT)    : {rt_txt} | Папка yt-zapret2: {ex_txt}")
    else:
        console.print("  Защитник Windows         : [dim]не удалось получить статус[/dim]")
    console.print("-" * 62)

    console.print("  [1] Открыть настройки Smart App Control (Безопасность Windows)")
    console.print("  [2] Добавить папку yt-zapret2 в исключения Защитника Windows")
    console.print("  [0] Назад в главное меню")

    sub = Prompt.ask("Выберите действие", choices=["1", "2", "0"], default="0")
    if sub == "1":
        open_smart_app_control_settings()
    elif sub == "2":
        ok, msg = add_defender_exclusion(APP_DIR)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        sec = get_security_status()
    return sec


def run_foreground_strategy(bundle: BundlePaths, state: dict) -> None:
    if not ensure_no_competitors(allow_own_service=False):
        return

    tcp_args = state.get("custom_tcp_args") or []
    udp_args = state.get("custom_udp_args") or []
    raw_args = state.get("custom_raw_args") or []

    if not tcp_args and not raw_args:
        console.print("[yellow]Сначала подберите стратегию (пункты 1, 2 или 3).[/yellow]")
        return

    strat_name = state.get("selected_strategy_name") or "Пользовательская стратегия"
    console.print(f"\n[cyan]Разовый запуск:[/cyan] [bold]{strat_name}[/bold]")
    console.print(f"[dim]Логи winws2 пишутся в {WINWS2_DEBUG_LOG}. Для остановки нажмите Ctrl+C.[/dim]\n")

    engine = Winws2Engine(bundle)

    def _on_line(line: str) -> None:
        low = line.lower()
        if "error" in low or "fail" in low:
            console.print(f"  [red]{line}[/red]")
        elif "warn" in low:
            console.print(f"  [yellow]{line}[/yellow]")
        elif "windivert" in low or "initialized" in low:
            console.print(f"  [green]{line}[/green]")
        else:
            console.print(f"  [dim]{line}[/dim]")

    try:
        engine.start(
            domains_file=RUNTIME_DOMAINS_FILE,
            tcp_args=tcp_args if not raw_args else None,
            udp_args=udp_args if not raw_args else None,
            raw_args=raw_args if raw_args else None,
            enable_debug_log=True,
            on_line=_on_line,
        )
        while engine.is_running():
            time.sleep(0.5)
        console.print("[red]Процесс winws2.exe завершился.[/red]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Остановка по Ctrl+C...[/yellow]")
    finally:
        engine.stop()
        console.print("[green]Движок остановлен.[/green]")


def show_diagnostics() -> None:
    svc_inst, svc_run, svc_state = get_service_status()
    dns_ok, ips, dns_err = check_system_dns("www.youtube.com")
    console.print("\n[cyan]Диагностика:[/cyan]")
    console.print(f"  Служба             : {svc_state} (установлена={svc_inst}, работает={svc_run})")
    console.print(f"  DNS youtube.com    : {'OK -> ' + ', '.join(ips[:2]) if dns_ok else 'FAIL -> ' + dns_err}")
    console.print(f"  Основной лог       : [bold]{MAIN_LOG_FILE}[/bold]")
    console.print(f"  Отладка winws2     : [bold]{WINWS2_DEBUG_LOG}[/bold]")

    if MAIN_LOG_FILE.exists():
        console.print("\n[cyan]Последние 20 строк yt-zapret2.log:[/cyan]")
        lines = MAIN_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
        for ln in lines[-20:]:
            console.print(f"  [dim]{ln}[/dim]")


def main() -> int:
    if sys.platform != "win32":
        console.print("[red]Этот инструмент работает только на Windows (требуется WinDivert).[/red]")
        return 1

    if not is_admin():
        console.print("[yellow]Для работы WinDivert и служб Windows требуются права администратора.[/yellow]")
        if Confirm.ask("Перезапустить от имени администратора (UAC)?", default=True):
            if relaunch_as_admin():
                return 0
            console.print("[red]Не удалось получить права администратора.[/red]")
        return 1

    setup_logging()
    logger.info("Interactive session initialized with administrator privileges.")

    console.print(Panel.fit(
        "[bold cyan]YouTube Zapret2 Auto-Manager[/bold cyan]\nСтрого YouTube | Движок bol-van/zapret2 (winws2) + Deno",
        border_style="cyan"))

    sec = get_security_status()
    if sec.sac_blocking:
        console.print(Panel(
            "[bold red]Включён Smart App Control (Интеллектуальное управление приложениями)![/bold red]\n"
            "Он заблокирует запуск winws2.exe и deno.exe.\n"
            "Откройте: Безопасность Windows -> Управление приложениями и браузером -> "
            "Параметры интеллектуального управления приложениями -> Выкл.",
            border_style="red",
        ))
        if Confirm.ask("Открыть это окно настроек сейчас?", default=False):
            open_smart_app_control_settings()

    with console.status("[cyan]Проверка обновлений движка, Deno и стратегий...[/cyan]"):
        sync_ok, sync_msg = sync_runtime_configs()
        upd_ok, upd_msg, bundle = check_and_update_bundle(force=False)
        deno_ok, deno_msg, _ = check_and_update_deno(force=False)

    console.print(f"  [{'green' if sync_ok else 'yellow'}]{sync_msg}[/{'green' if sync_ok else 'yellow'}]")
    console.print(f"  [{'green' if upd_ok else 'red'}]{upd_msg}[/{'green' if upd_ok else 'red'}]")
    console.print(f"  [{'green' if deno_ok else 'yellow'}]{deno_msg}[/{'green' if deno_ok else 'yellow'}]")

    if bundle is None:
        console.print(f"[red]Запуск невозможен без zapret-win-bundle. Подробности в логе: {MAIN_LOG_FILE}[/red]")
        shutdown_logging()
        return 1

    while True:
        state = load_state()
        sec = get_security_status()
        svc_inst, svc_run, _ = get_service_status()
        selected_name = state.get("selected_strategy_name") or "не выбрана"
        selected_speed = float(state.get("last_speed_mbps") or 0.0)

        sac_color = "red" if sec.sac_blocking else ("green" if sec.sac_state == 0 else "yellow")
        excl_str = (
            "[green]В исключениях[/green]"
            if sec.app_dir_excluded
            else ("[yellow]Не в исключениях[/yellow]" if sec.app_dir_excluded is False else "[dim]Неизвестно[/dim]")
        )

        console.print("\n" + "=" * 64)
        console.print(f"  Выбранная стратегия : [cyan]{selected_name}[/cyan] ({selected_speed:.2f} Мбит/с)")
        console.print(
            f"  Служба автозапуска  : "
            + ("[green]РАБОТАЕТ[/green]" if svc_run else (
                "[yellow]УСТАНОВЛЕНА (ОСТАНОВЛЕНА)[/yellow]" if svc_inst else "[dim]НЕ УСТАНОВЛЕНА[/dim]"))
        )
        console.print(f"  Smart App Control   : [{sac_color}]{sec.sac_label}[/{sac_color}] | Defender: {excl_str}")
        console.print(f"  Файл диагностики    : [dim]{MAIN_LOG_FILE}[/dim]")
        console.print("=" * 64)

        console.print("  [1] Подход 1: Умный автоподбор из каталога стратегий (глубокий тест)")
        console.print("  [2] Подход 2: Глубокий анализ через официальный blockcheck2")
        console.print("  [3] Подход 3: Оркестратор circular (автоперебор внутри winws2)")
        console.print("  [4] Разовый запуск выбранной стратегии (в этом окне)")
        console.print("  [5] Установить в систему (Служба Windows после перезагрузки)")
        console.print("  [6] Защита Windows (Smart App Control и исключения Защитника)")
        console.print("  [7] Статус службы и диагностические логи")
        console.print("  [8] Принудительно обновить движок, Deno и стратегии")
        console.print("  [9] Полное удаление из системы (служба + WinDivert + все файлы)")
        console.print("  [0] Выход")

        choice = Prompt.ask("Выберите действие", choices=["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"],
                            default="1")

        if choice == "1":
            if not ensure_sac_allows_execution(sec):
                continue
            if svc_run:
                console.print(
                    "[yellow]Остановите установленную службу перед тестом (пункт 9 или sc stop yt-zapret2).[/yellow]")
                continue
            if not ensure_no_competitors(allow_own_service=False):
                continue
            winner = pick_best_strategy(bundle, RUNTIME_DOMAINS_FILE, RUNTIME_STRATEGIES_FILE, console)
            if winner:
                state["selected_strategy_id"] = winner.strategy.get("id", "catalog")
                state["selected_strategy_name"] = winner.strategy.get("name", "catalog")
                state["selected_mode"] = "catalog"
                state["custom_tcp_args"] = winner.strategy.get("tcp_args", [])
                state["custom_udp_args"] = winner.strategy.get("udp_args", [])
                state["custom_raw_args"] = []
                state["last_speed_mbps"] = winner.result.googlevideo_speed_mbps
                save_state(state)
                console.print(
                    f"\n[bold green]Сохранена лучшая стратегия: {state['selected_strategy_name']}[/bold green]")

        elif choice == "2":
            if not ensure_sac_allows_execution(sec):
                continue
            if svc_run:
                console.print("[yellow]Остановите установленную службу перед запуском blockcheck2.[/yellow]")
                continue
            if not ensure_no_competitors(allow_own_service=False):
                continue
            tcp_args, res = run_blockcheck2_for_youtube(bundle, RUNTIME_DOMAINS_FILE, console)
            if tcp_args:
                state["selected_strategy_id"] = "blockcheck2"
                state["selected_strategy_name"] = f"blockcheck2: {' '.join(tcp_args)}"
                state["selected_mode"] = "blockcheck2"
                state["custom_tcp_args"] = tcp_args
                state["custom_udp_args"] = ["--payload=quic_initial",
                                            "--lua-desync=fake:blob=fake_default_quic:repeats=6"]
                state["custom_raw_args"] = []
                state["last_speed_mbps"] = res.googlevideo_speed_mbps if res else 0.0
                save_state(state)
                console.print("\n[bold green]Стратегия от blockcheck2 сохранена![/bold green]")

        elif choice == "3":
            if not ensure_sac_allows_execution(sec):
                continue
            if svc_run:
                console.print("[yellow]Остановите установленную службу перед тестом.[/yellow]")
                continue
            if not ensure_no_competitors(allow_own_service=False):
                continue
            raw_args, res = test_circular_strategy(bundle, RUNTIME_DOMAINS_FILE, console)
            state["selected_strategy_id"] = "circular"
            state["selected_strategy_name"] = "Circular Orchestrator (5 стратегий)"
            state["selected_mode"] = "circular"
            state["custom_tcp_args"] = []
            state["custom_udp_args"] = []
            state["custom_raw_args"] = raw_args
            state["last_speed_mbps"] = res.googlevideo_speed_mbps
            save_state(state)
            console.print("[bold green]Конфигурация circular сохранена![/bold green]")

        elif choice == "4":
            if not ensure_sac_allows_execution(sec):
                continue
            if svc_run:
                console.print("[yellow]Сейчас уже работает фоновая служба yt-zapret2.[/yellow]")
                if Confirm.ask("Остановить службу, чтобы запустить стратегию в этом окне?", default=False):
                    stop_and_delete_service()
                else:
                    continue
            run_foreground_strategy(bundle, state)

        elif choice == "5":
            if not ensure_sac_allows_execution(sec):
                continue
            if not state.get("custom_tcp_args") and not state.get("custom_raw_args"):
                console.print("[yellow]Сначала подберите или выберите стратегию (пункты 1, 2 или 3).[/yellow]")
                continue
            if not ensure_no_competitors(allow_own_service=True):
                continue
            ok, msg = install_or_update_service(
                bundle=bundle,
                domains_file=RUNTIME_DOMAINS_FILE,
                tcp_args=state.get("custom_tcp_args") or None,
                udp_args=state.get("custom_udp_args") or None,
                raw_args=state.get("custom_raw_args") or None,
            )
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

        elif choice == "6":
            handle_security_menu()

        elif choice == "7":
            show_diagnostics()

        elif choice == "8":
            if svc_run:
                console.print(
                    "[yellow]Для обновления файлов winws2.exe сначала остановите службу (или выберите пункт 9).[/yellow]")
                continue
            if not ensure_no_competitors(allow_own_service=False):
                continue
            sync_ok, sync_msg = sync_runtime_configs()
            upd_ok, upd_msg, new_bundle = check_and_update_bundle(force=True)
            deno_ok, deno_msg, _ = check_and_update_deno(force=True)
            if new_bundle:
                bundle = new_bundle
            console.print(f"  [{'green' if sync_ok else 'yellow'}]{sync_msg}[/{'green' if sync_ok else 'yellow'}]")
            console.print(f"  [{'green' if upd_ok else 'red'}]{upd_msg}[/{'green' if upd_ok else 'red'}]")
            console.print(f"  [{'green' if deno_ok else 'yellow'}]{deno_msg}[/{'green' if deno_ok else 'yellow'}]")

        elif choice == "9":
            if Confirm.ask(
                    "[bold red]Точно полностью удалить службу yt-zapret2, драйвер WinDivert и все файлы?[/bold red]",
                    default=False):
                ok, report_lines = complete_uninstall()
                for line in report_lines:
                    console.print(f"  • {line}")
                if ok:
                    console.print("[bold green]Полное удаление завершено.[/bold green]")
                    return 0
                console.print("[yellow]Удаление завершилось с предупреждениями.[/yellow]")
                return 1

        elif choice == "0":
            shutdown_logging()
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
