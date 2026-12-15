from __future__ import annotations

import logging
import time
from pathlib import Path

from rich.console import Console

from bench.tester import DeepTestResult, YouTubeDeepTester
from core.engine import Winws2Engine
from core.updater import BundlePaths

logger = logging.getLogger(__name__)


def build_circular_raw_args() -> list[str]:
    """
    Approach 3: Build zapret2 built-in Lua 'circular' orchestrator profile for YouTube.
    Automatically cycles across ranked strategies 1..5 per host when DPI resets/stalls occur.
    """
    return [
        # Profile 1: TCP 443 TLS with circular auto-fallback orchestrator
        "--filter-tcp=443",
        "--filter-l7=tls",
        "--hostlist={HOSTLIST}",
        "--in-range=-s4096",
        "--out-range=-d10",
        "--payload=tls_client_hello",
        "--lua-desync=circular:fails=2:maxtime=60:retrans=2:maxseq=16384:reset",
        # Strategy 1: YouTube WS (wssize + multidisorder)
        "--lua-desync=wssize:wsize=1:scale=6:strategy=1",
        "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero:strategy=1",
        # Strategy 2: Fake TLS (autottl + rndsni) + multisplit
        "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:ip_autottl=-2,3-20:repeats=6:strategy=2",
        "--lua-desync=multisplit:pos=1,midsld:strategy=2",
        # Strategy 3: HostFakeSplit
        "--lua-desync=hostfakesplit:midhost=midsld:host=www.google.com:tcp_md5:strategy=3",
        # Strategy 4: FakedSplit with tcp_md5 + autottl
        "--lua-desync=fakedsplit:pos=midsld:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:tcp_md5:strategy=4",
        # Strategy 5 (final): Multisplit with seqovl=681
        "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=fake_default_tls:strategy=5:final",
        # Profile 2: UDP 443 QUIC with circular fake
        "--new",
        "--filter-udp=443",
        "--filter-l7=quic",
        "--hostlist={HOSTLIST}",
        "--out-range=-d6",
        "--payload=quic_initial",
        "--lua-desync=circular:fails=2:maxtime=60:udp_out=4:udp_in=1",
        "--lua-desync=fake:blob=fake_default_quic:repeats=6:strategy=1",
        "--lua-desync=fake:blob=fake_default_quic:ip_autottl=-2,3-20:repeats=8:strategy=2:final",
    ]


def test_circular_strategy(
        bundle: BundlePaths,
        domains_file: Path,
        console: Console,
) -> tuple[list[str], DeepTestResult]:
    raw_args = build_circular_raw_args()
    tester = YouTubeDeepTester()
    engine = Winws2Engine(bundle)

    console.print("\n[cyan]Запуск и глубокое тестирование оркестратора circular (5 встроенных стратегий)...[/cyan]")
    logger.info("Testing circular orchestrator strategy...")

    try:
        engine.start(domains_file=domains_file, raw_args=raw_args)
        time.sleep(1.5)
        if not engine.is_running():
            res = DeepTestResult(error="winws2.exe завершился сразу после запуска")
        else:
            # Give circular up to 2 passes if first strategy stalls on ISP
            res = tester.run_deep_test()
            if not res.success:
                console.print(
                    "[yellow]Первая итерация не пробила, даю оркестратору circular переключиться на следующую стратегию...[/yellow]")
                time.sleep(1.0)
                res = tester.run_deep_test()
    finally:
        engine.stop()
        time.sleep(0.4)

    if res.success:
        console.print(
            f"[green][OK][/green] circular сработал! youtube.com: {res.youtube_ms:.0f} мс | "
            f"googlevideo: [bold green]{res.googlevideo_speed_mbps:.2f} Мбит/с[/bold green]"
        )
    else:
        console.print(f"[red][FAIL][/red] {res.error}")

    return raw_args, res
