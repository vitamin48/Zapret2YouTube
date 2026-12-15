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
from bench.tester import (
    DOH_PROVIDERS,
    detect_active_physical_adapter,
    diagnose_youtube_dns,
    enable_windows_doh,
    heal_network_adapter,
    probe_working_doh_provider,
)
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
from core.process_guard import check_competitors, stop_competitors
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
    discover_bundle_paths,
    sync_runtime_configs,
)

console = Console()
logger = logging.getLogger(__name__)


def warn_if_vpn_running() -> None:
    console.print(
        "[yellow]Напоминание: перед подбором стратегий VPN (в т.ч. Happ) должен быть выключен — иначе тест будет ложным.[/yellow]")
    report = check_competitors(own_winws2_running=False)
    if report.vpn_processes:
        vpn_list = ", ".join(f"{name} (PID {pid})" for pid, name in report.vpn_processes)
        console.print(f"[bold yellow][!] Обнаружены запущенные VPN-процессы: {vpn_list}[/bold yellow]")
        console.print(
            "[yellow]Отключите VPN в интерфейсе приложения и нажмите Enter, когда будете готовы продолжить.[/yellow]")
        Prompt.ask("Нажмите Enter для продолжения", default="")


def ensure_no_competitors(allow_own_service: bool = False, interactive_kill: bool = True) -> bool:
    _, own_running, _ = get_service_status()
    report = check_competitors(own_winws2_running=(own_running and allow_own_service))
    if not report.has_conflicts:
        return True

    console.print("\n[bold red]ОБНАРУЖЕНЫ КОНКУРИРУЮЩИЕ ПРОЦЕССЫ / СЛУЖБЫ ОБХОДА DPI![/bold red]")
    for pid, name, exe in report.processes:
        console.print(f"  • Процесс: [bold]{name}[/bold] (PID {pid}) — {exe}")
    for svc_name, svc_disp in report.services:
        console.print(f"  • Служба:  [bold]{svc_name}[/bold] ({svc_disp})")
    if report.windivert_busy_by_other:
        console.print("  • Драйвер [bold]WinDivert[/bold] сейчас активен и занят другой программой.")

    if interactive_kill and Confirm.ask(
            "\nЗавершить/остановить найденные конкурирующие процессы и службы автоматически?", default=True):
        actions = stop_competitors(report)
        for act in actions:
            console.print(f"  [cyan]• {act}[/cyan]")
        time.sleep(0.5)
        recheck = check_competitors(own_winws2_running=(own_running and allow_own_service))
        if not recheck.has_conflicts:
            console.print("[green][OK] Конкурирующие процессы остановлены.[/green]")
            return True
        console.print("[red]Не все конкуренты удалось остановить автоматически. Закройте их вручную.[/red]")
        return False

    console.print("[yellow]Завершите указанные программы/службы и повторите шаг.[/yellow]")
    return False


def ensure_sac_allows_execution(sec: SecurityStatus, strict_auto: bool = False) -> bool:
    if not sec.sac_blocking:
        return True
    console.print(
        "\n[bold red]ВНИМАНИЕ: Включён Smart App Control (Интеллектуальное управление приложениями)![/bold red]")
    console.print(
        "[yellow]Windows 11 заблокирует запуск winws2.exe и deno.exe, пока Smart App Control не выключен.[/yellow]")
    console.print(
        "[dim]Путь: Безопасность Windows -> Управление приложениями и браузером -> Параметры интеллектуального управления -> Выкл.[/dim]")
    if Confirm.ask("Открыть настройки Smart App Control сейчас?", default=True):
        open_smart_app_control_settings()
    if strict_auto:
        return Confirm.ask("Вы отключили Smart App Control и хотите продолжить?", default=False)
    return Confirm.ask("Всё равно попытаться продолжить?", default=False)


def ensure_defender_exclusion_before_download() -> None:
    """Offer adding APP_DIR to Defender exclusions before downloading zapret-win-bundle to avoid quarantine."""
    sec = get_security_status()
    if sec.defender_realtime and sec.app_dir_excluded is False:
        console.print("\n[yellow][!] Защитник Windows активен, а папка приложения ещё не в исключениях.[/yellow]")
        console.print(
            "[dim]Архив zapret-win-bundle содержит WinDivert/winws2.exe и без исключения может быть удалён Защитником при скачивании.[/dim]")
        if Confirm.ask(f"Добавить папку {APP_DIR} в исключения Защитника Windows перед скачиванием?", default=True):
            ok, msg = add_defender_exclusion(APP_DIR)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            time.sleep(0.5)


def ensure_dns_ready() -> bool:
    diag = diagnose_youtube_dns("www.youtube.com")
    if diag.ok:
        console.print(
            f"[green][OK][/green] Системный DNS чист и работает: www.youtube.com -> {', '.join(diag.system_ips[:2])}")
        return True

    if diag.is_spoofed:
        console.print("\n[bold red][!] ОБНАРУЖЕНА ПОДМЕНА DNS (DNS HIJACKING)![/bold red]")
        console.print(f"[yellow]{diag.error}[/yellow]")
        console.print(
            "[dim]Из-за этого winws2 пытается подключиться к заглушке провайдера вместо серверов YouTube.[/dim]")

        adapter = detect_active_physical_adapter()
        doh_choice = diag.doh_provider
        if not doh_choice:
            probed = probe_working_doh_provider("www.youtube.com")
            if probed:
                doh_choice = probed[0]

        if adapter and doh_choice:
            provider_label = DOH_PROVIDERS[doh_choice]["label"]
            console.print(f"\nНайдено подключение: [bold cyan]{adapter.alias}[/bold cyan] ({adapter.description})")
            console.print(f"Доступен шифрованный DoH-резолвер: [green]{provider_label}[/green]")
            if Confirm.ask(
                    f"Включить {provider_label} с шифрованием DoH на подключении '{adapter.alias}' автоматически?",
                    default=True):
                _, logs = enable_windows_doh(adapter, provider=doh_choice)
                for line in logs:
                    console.print(f"  [cyan]• {line}[/cyan]")
                time.sleep(1.0)
                diag2 = diagnose_youtube_dns("www.youtube.com")
                if diag2.ok:
                    console.print(
                        f"[green][OK][/green] Подмена DNS устранена! www.youtube.com -> {', '.join(diag2.system_ips[:2])}")
                    return True
                console.print(f"[red]После настройки DoH DNS всё ещё отвечает некорректно: {diag2.error}[/red]")
        elif not adapter:
            console.print(
                "[yellow]Не удалось определить активный физический адаптер. Включите DoH (8.8.8.8 или 1.1.1.1) вручную в параметрах сети Windows 11.[/yellow]")
        else:
            console.print(
                "[yellow]DoH-серверы 8.8.8.8 / 1.1.1.1 недоступны — включите DoH вручную или проверьте соединение.[/yellow]")

        return Confirm.ask("Продолжить без исправления DNS (подбор почти наверняка провалится)?", default=False)

    # DNS did not resolve at all
    console.print("\n[bold red][!] Системный DNS не может разрешить www.youtube.com![/bold red]")
    console.print(f"[yellow]Причина: {diag.error}[/yellow]")

    adapter = detect_active_physical_adapter()
    if adapter:
        console.print(
            f"\nНайдено активное сетевое подключение: [bold cyan]{adapter.alias}[/bold cyan] ({adapter.description})")
        if Confirm.ask(f"Очистить кэш DNS и перезапустить подключение '{adapter.alias}'?", default=True):
            _, logs = heal_network_adapter(adapter)
            for line in logs:
                console.print(f"  [dim]• {line}[/dim]")
            diag2 = diagnose_youtube_dns("www.youtube.com")
            if diag2.ok:
                console.print(
                    f"[green][OK][/green] DNS восстановлен: www.youtube.com -> {', '.join(diag2.system_ips[:2])}")
                return True
            if diag2.is_spoofed:
                return ensure_dns_ready()
            probed = probe_working_doh_provider("www.youtube.com")
            if probed and Confirm.ask(
                    f"Системный DNS не отвечает, но доступен {DOH_PROVIDERS[probed[0]]['label']}. Настроить DoH на '{adapter.alias}'?",
                    default=True,
            ):
                _, doh_logs = enable_windows_doh(adapter, provider=probed[0])
                for line in doh_logs:
                    console.print(f"  [cyan]• {line}[/cyan]")
                diag3 = diagnose_youtube_dns("www.youtube.com")
                if diag3.ok:
                    console.print(
                        f"[green][OK][/green] DNS восстановлен через DoH: www.youtube.com -> {', '.join(diag3.system_ips[:2])}")
                    return True
            console.print(f"[red]DNS всё ещё не отвечает: {diag2.error}[/red]")
    else:
        console.print("[yellow]Не удалось определить активный физический сетевой адаптер автоматически.[/yellow]")

    return Confirm.ask("Продолжить без подтверждённого DNS (тесты могут завершиться ошибкой)?", default=False)


def handle_security_menu() -> SecurityStatus:
    sec = get_security_status()
    console.print("\n" + "-" * 64)
    console.print("[bold cyan]Проверка защиты Windows:[/bold cyan]")
    sac_color = "red" if sec.sac_blocking else ("green" if sec.sac_state == 0 else "yellow")
    console.print(f"  Smart App Control        : [{sac_color}]{sec.sac_label}[/{sac_color}]")
    if sec.defender_enabled is not None:
        rt_txt = "Включена" if sec.defender_realtime else "Выключена"
        ex_txt = "[green]В исключениях[/green]" if sec.app_dir_excluded else "[yellow]НЕ в исключениях[/yellow]"
        console.print(f"  Защитник Windows (RT)    : {rt_txt} | Папка yt-zapret2: {ex_txt}")
    else:
        console.print("  Защитник Windows         : [dim]не удалось получить статус[/dim]")
    console.print("-" * 64)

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
    if not ensure_no_competitors(allow_own_service=False, interactive_kill=True):
        return

    tcp_args = state.get("custom_tcp_args") or []
    udp_args = state.get("custom_udp_args") or []
    raw_args = state.get("custom_raw_args") or []

    if not tcp_args and not raw_args:
        console.print("[yellow]Сначала подберите стратегию.[/yellow]")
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
    diag = diagnose_youtube_dns("www.youtube.com")
    console.print("\n[cyan]Диагностика:[/cyan]")
    console.print(f"  Служба             : {svc_state} (установлена={svc_inst}, работает={svc_run})")
    if diag.ok:
        console.print(f"  DNS youtube.com    : [green]OK[/green] -> {', '.join(diag.system_ips[:2])}")
    elif diag.is_spoofed:
        console.print(f"  DNS youtube.com    : [red]ПОДМЕНА DNS[/red] -> {diag.error}")
    else:
        console.print(f"  DNS youtube.com    : [red]FAIL[/red] -> {diag.error}")
    console.print(f"  Основной лог       : [bold]{MAIN_LOG_FILE}[/bold]")
    console.print(f"  Отладка winws2     : [bold]{WINWS2_DEBUG_LOG}[/bold]")

    if MAIN_LOG_FILE.exists():
        console.print("\n[cyan]Последние 20 строк yt-zapret2.log:[/cyan]")
        lines = MAIN_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
        for ln in lines[-20:]:
            console.print(f"  [dim]{ln}[/dim]")


def run_automatic_wizard(bundle: BundlePaths) -> str:
    """
    Guided automatic installation flow:
    Smart App Control -> VPN warning & Competitors -> DNS (+ DoH / adapter heal) -> Pick best strategy -> Install?
    Returns 'manual' to enter manual menu, or 'exit' to quit.
    """
    console.print("\n" + "=" * 64)
    console.print("[bold cyan]АВТОМАТИЧЕСКАЯ НАСТРОЙКА YOUTUBE (ПОШАГОВО)[/bold cyan]")
    console.print("=" * 64)

    # Шаг 1: Проверка только Smart App Control
    console.print("\n[bold white]Шаг 1/4: Проверка Smart App Control...[/bold white]")
    sec = get_security_status()
    sac_color = "red" if sec.sac_blocking else ("green" if sec.sac_state == 0 else "yellow")
    console.print(f"  Smart App Control: [{sac_color}]{sec.sac_label}[/{sac_color}]")
    if not ensure_sac_allows_execution(sec, strict_auto=True):
        return "manual" if Confirm.ask("Перейти в ручное меню?", default=False) else "exit"

    # Шаг 2: Предупреждение о VPN и остановка конкурирующих обходчиков
    console.print("\n[bold white]Шаг 2/4: Проверка VPN и конкурирующих программ...[/bold white]")
    warn_if_vpn_running()

    _, svc_run, _ = get_service_status()
    if svc_run:
        console.print("[yellow]Обнаружена уже работающая служба yt-zapret2.[/yellow]")
        if Confirm.ask("Остановить текущую службу yt-zapret2 для переподбора стратегии?", default=True):
            stop_and_delete_service()
        else:
            return "manual" if Confirm.ask("Перейти в ручное меню?", default=True) else "exit"

    if not ensure_no_competitors(allow_own_service=False, interactive_kill=True):
        return "manual" if Confirm.ask("Перейти в ручное меню?", default=False) else "exit"

    # Шаг 3: Проверка системного DNS (с детектом подмены, DoH и перезапуском адаптера)
    console.print("\n[bold white]Шаг 3/4: Проверка системного DNS...[/bold white]")
    if not ensure_dns_ready():
        return "manual" if Confirm.ask("Перейти в ручное меню?", default=False) else "exit"

    # Шаг 4: Подбор лучшей стратегии (прогон всех 12 -> при неудаче circular -> blockcheck2)
    console.print("\n[bold white]Шаг 4/4: Подбор рабочей стратегии для YouTube...[/bold white]")
    state = load_state()
    winner = pick_best_strategy(bundle, RUNTIME_DOMAINS_FILE, RUNTIME_STRATEGIES_FILE, console)

    strategy_ready = False
    if winner and winner.result.success:
        state["selected_strategy_id"] = winner.strategy.get("id", "catalog")
        state["selected_strategy_name"] = winner.strategy.get("name", "catalog")
        state["selected_mode"] = "catalog"
        state["custom_tcp_args"] = winner.strategy.get("tcp_args", [])
        state["custom_udp_args"] = winner.strategy.get("udp_args", [])
        state["custom_raw_args"] = []
        state["last_speed_mbps"] = winner.result.googlevideo_speed_mbps
        save_state(state)
        strategy_ready = True
    else:
        console.print(
            "\n[yellow]Ни одна одиночная стратегия не прошла полный тест видеопотока. Пробую оркестратор circular...[/yellow]")
        raw_args, circ_res = test_circular_strategy(bundle, RUNTIME_DOMAINS_FILE, console)
        if circ_res.success:
            state["selected_strategy_id"] = "circular"
            state["selected_strategy_name"] = "Circular Orchestrator (5 стратегий)"
            state["selected_mode"] = "circular"
            state["custom_tcp_args"] = []
            state["custom_udp_args"] = []
            state["custom_raw_args"] = raw_args
            state["last_speed_mbps"] = circ_res.googlevideo_speed_mbps
            save_state(state)
            strategy_ready = True
        else:
            if Confirm.ask("Попробовать глубокое сканирование через официальный blockcheck2 (2–6 минут)?",
                           default=False):
                tcp_args, bc_res = run_blockcheck2_for_youtube(bundle, RUNTIME_DOMAINS_FILE, console)
                if tcp_args:
                    state["selected_strategy_id"] = "blockcheck2"
                    state["selected_strategy_name"] = f"blockcheck2: {' '.join(tcp_args)}"
                    state["selected_mode"] = "blockcheck2"
                    state["custom_tcp_args"] = tcp_args
                    state["custom_udp_args"] = ["--payload=quic_initial",
                                                "--lua-desync=fake:blob=fake_default_quic:repeats=6"]
                    state["custom_raw_args"] = []
                    state["last_speed_mbps"] = bc_res.googlevideo_speed_mbps if bc_res else 0.0
                    save_state(state)
                    strategy_ready = True

            if not strategy_ready and winner and winner.result.youtube_ok:
                state["selected_strategy_id"] = winner.strategy.get("id", "catalog")
                state["selected_strategy_name"] = winner.strategy.get("name", "catalog")
                state["selected_mode"] = "catalog"
                state["custom_tcp_args"] = winner.strategy.get("tcp_args", [])
                state["custom_udp_args"] = winner.strategy.get("udp_args", [])
                state["custom_raw_args"] = []
                state["last_speed_mbps"] = 0.0
                save_state(state)
                strategy_ready = True
                console.print(
                    f"[yellow]Сохранена частично рабочая стратегия: {state['selected_strategy_name']} (youtube.com открылся).[/yellow]")

    if not strategy_ready:
        console.print(
            "[red]К сожалению, рабочая стратегия не найдена. Попробуйте ручной режим или проверьте логи.[/red]")
        return "manual" if Confirm.ask("Перейти в ручное меню?", default=True) else "exit"

    # Финал: Установка в систему или разовый запуск
    console.print("\n" + "=" * 64)
    console.print(f"[bold green]Готово! Выбрана стратегия: {state['selected_strategy_name']}[/bold green]")
    console.print("=" * 64)
    console.print("Установить эту стратегию в систему (работает автоматически после перезагрузки)?")
    console.print("  [1] Да — установить как службу Windows и запустить в фоне (рекомендуется)")
    console.print("  [2] Нет — запустить только сейчас в этом окне")
    console.print("  [3] Перейти в ручное меню")

    act = Prompt.ask("Выберите действие", choices=["1", "2", "3"], default="1")
    if act == "1":
        ok, msg = install_or_update_service(
            bundle=bundle,
            domains_file=RUNTIME_DOMAINS_FILE,
            tcp_args=state.get("custom_tcp_args") or None,
            udp_args=state.get("custom_udp_args") or None,
            raw_args=state.get("custom_raw_args") or None,
        )
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok:
            console.print(
                "[green]Теперь YouTube работает в фоне и после перезагрузки ПК. Это окно можно закрывать![/green]")
        return "manual" if Confirm.ask("Открыть ручное меню?", default=False) else "exit"

    if act == "2":
        run_foreground_strategy(bundle, state)
        return "manual" if Confirm.ask("Перейти в ручное меню?", default=False) else "exit"

    return "manual"


def run_manual_menu(bundle: BundlePaths) -> int:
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
            "  Служба автозапуска  : "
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
                    "[yellow]Остановите установленную службу перед тестом (или используйте пункт 9).[/yellow]")
                continue
            warn_if_vpn_running()
            if not ensure_no_competitors(allow_own_service=False, interactive_kill=True):
                continue
            if not ensure_dns_ready():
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
            warn_if_vpn_running()
            if not ensure_no_competitors(allow_own_service=False, interactive_kill=True):
                continue
            if not ensure_dns_ready():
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
            warn_if_vpn_running()
            if not ensure_no_competitors(allow_own_service=False, interactive_kill=True):
                continue
            if not ensure_dns_ready():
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
            if not ensure_no_competitors(allow_own_service=True, interactive_kill=True):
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
            if not ensure_no_competitors(allow_own_service=False, interactive_kill=True):
                continue
            ensure_defender_exclusion_before_download()
            sync_ok, sync_msg = sync_runtime_configs()
            upd_ok, upd_msg, new_bundle = check_and_update_bundle(force=True, console=console)
            deno_ok, deno_msg, _ = check_and_update_deno(force=True, console=console)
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

    if discover_bundle_paths() is None:
        ensure_defender_exclusion_before_download()

    console.print("[cyan]Проверка и обновление компонентов...[/cyan]")
    sync_ok, sync_msg = sync_runtime_configs()
    upd_ok, upd_msg, bundle = check_and_update_bundle(force=False, console=console)
    deno_ok, deno_msg, _ = check_and_update_deno(force=False, console=console)

    if bundle is None:
        console.print(f"[red]{upd_msg}[/red]")
        console.print(f"[red]Запуск невозможен без zapret-win-bundle. Подробности в логе: {MAIN_LOG_FILE}[/red]")
        shutdown_logging()
        return 1

    # Очищаем консоль один раз перед стартовым меню выбора типа установки
    console.clear()
    console.print(Panel.fit(
        "[bold cyan]YouTube Zapret2 Auto-Manager[/bold cyan]\nСтрого YouTube | Движок bol-van/zapret2 (winws2) + Deno",
        border_style="cyan"))
    console.print(f"  [{'green' if sync_ok else 'yellow'}]{sync_msg}[/{'green' if sync_ok else 'yellow'}]")
    console.print(f"  [{'green' if upd_ok else 'red'}]{upd_msg}[/{'green' if upd_ok else 'red'}]")
    console.print(f"  [{'green' if deno_ok else 'yellow'}]{deno_msg}[/{'green' if deno_ok else 'yellow'}]")

    console.print("\nВыберите тип установки:")
    console.print("  [1] - Автоматическая установка (рекомендуется)")
    console.print("  [2] - Ручная установка (для опытных пользователей)")
    console.print("  [0] - Выход")

    mode = Prompt.ask("Ваш выбор", choices=["1", "2", "0"], default="1")
    if mode == "0":
        shutdown_logging()
        return 0

    if mode == "1":
        next_step = run_automatic_wizard(bundle)
        if next_step != "manual":
            shutdown_logging()
            return 0

    return run_manual_menu(bundle)


if __name__ == "__main__":
    raise SystemExit(main())
