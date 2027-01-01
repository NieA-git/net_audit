import concurrent.futures
import datetime
import os
import re
import socket
import ssl
import subprocess
import time

YT_STREAM_DOMAINS = (
    "a.rtmps.youtube.com",
    "b.rtmps.youtube.com",
    "a.rtmp.youtube.com",
    "b.rtmp.youtube.com",
)

TWITCH_INGEST_DOMAINS = (
    ("Twitch", "ingest.global-contribute.live-video.net"),
    ("Twitch", "live.twitch.tv"),
)

DNS_CHECK_DOMAINS = {
    "YT": ("youtube.com", "www.youtube.com"),
    "DC": ("discord.com",),
    "CF": ("www.cloudflare.com",),
}

CONTROL_DNS_DOMAIN = "ya.ru"

DNS_SERVERS = [
    ("Системный", ""),
    ("Quad9", "9.9.9.9"),
    ("Quad9 Alt", "149.112.112.112"),
    ("AdGuard", "94.140.14.14"),
    ("AdGuard Alt", "94.140.15.15"),
    ("Yandex", "77.88.8.8"),
    ("Yandex Alt", "77.88.8.1"),
    ("Cloudflare", "1.1.1.1"),
    ("Google", "8.8.8.8"),
    ("NextDNS", "45.90.28.190"),
    ("ControlD", "76.76.2.0"),
    ("CleanBrowsing", "185.228.168.9"),
    ("Comodo", "8.26.56.26"),
    ("Level3", "4.2.2.1"),
    ("Verisign", "64.6.64.6"),
]

WEB_AUDIT_TARGETS = [
    ("Yandex", "ya.ru", True),
    ("VK", "vk.com", True),
    ("Pikabu", "pikabu.ru", True),
    ("Google Main", "www.google.com", True),
    ("Twitch Web", "www.twitch.tv", True),
    ("YouTube Web", "www.youtube.com", False),
    ("YouTube Img", "i.ytimg.com", False),
    ("YT Video Redir", "redirector.googlevideo.com", False),
    ("Discord Main", "discord.com", False),
    ("Discord Gateway", "gateway.discord.gg", False),
    ("Discord CDN", "cdn.discordapp.com", False),
    ("Cloudflare Web", "www.cloudflare.com", False),
    ("Cloudflare CDN", "cdnjs.cloudflare.com", False),
]

log_lines = []


def out_print(text=""):
    print(text, flush=True)
    log_lines.append(text)


def raw_nslookup(domain, dns_ip, timeout=3):
    cmd = ["nslookup", domain]
    if dns_ip:
        cmd.append(dns_ip)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = res.stdout + res.stderr
        if "Non-existent domain" in out or "NXDOMAIN" in out:
            return "NXDOMAIN", []
        if "refused" in out.lower():
            return "REFUSED", []
        if "timed out" in out.lower():
            return "TIMEOUT", []

        lines = out.splitlines()
        answer_started = False
        ips = []
        for line in lines:
            if "Name:" in line or "Имя:" in line or domain in line:
                answer_started = True
            if answer_started:
                found = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
                for ip in found:
                    if ip != dns_ip and ip not in ips:
                        ips.append(ip)
        if ips:
            return "OK", ips
        return "EMPTY", []
    except subprocess.TimeoutExpired:
        return "TIMEOUT", []
    except Exception as e:
        return type(e).__name__.upper(), []


def check_single_dns(item):
    name, dns_ip = item
    dns_disp = dns_ip if dns_ip else "auto"

    ctrl_st, _ = raw_nslookup(CONTROL_DNS_DOMAIN, dns_ip, timeout=3)
    if ctrl_st != "OK":
        status_col = f"БЛОК 53 ({ctrl_st})"
        line = f"{dns_disp:<16} | {status_col:<22} | {name}"
        return line, name, []

    results_map = {}
    for key, dom_list in DNS_CHECK_DOMAINS.items():
        group_st = "OK"
        for dom in dom_list:
            st, ips = raw_nslookup(dom, dns_ip, timeout=3)
            if st == "OK" and ips:
                continue
            elif st == "NXDOMAIN":
                group_st = "ПОДМЕНА DNS"
                break
            elif st == "TIMEOUT":
                group_st = "СБРОС DNS"
                break
            elif st == "EMPTY":
                group_st = "ПУСТО"
                break
            else:
                group_st = st
                break
        results_map[key] = group_st

    stream_ips = []
    for _ in range(2):
        st_s, ips_s = raw_nslookup(YT_STREAM_DOMAINS[0], dns_ip, timeout=4)
        if st_s == "OK" and ips_s:
            stream_ips = ips_s
            break

    all_ok = all(v == "OK" for v in results_map.values()) and bool(stream_ips)
    if all_ok:
        status_col = f"OK - {len(stream_ips):>2} IP"
    else:
        issues = [f"{k} - {v}" for k, v in results_map.items() if v != "OK"]
        status_col = ", ".join(issues) if issues else "НЕТ СТРИМ IP"

    line = f"{dns_disp:<16} | {status_col:<22} | {name}"
    return line, name, stream_ips


def test_web_single(item):
    name, host, is_garant = item
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return is_garant, False, f"{'-':<16} | {'-':<11} | {'ОШИБКА DNS':<22} | {name}"

    try:
        t0 = time.perf_counter()
        raw = socket.create_connection((ip, 443), timeout=3)
        tcp_ms = f"{round((time.perf_counter() - t0) * 1000, 1)} мс"
    except socket.timeout:
        return is_garant, False, f"{ip:<16} | {'-':<11} | {'БЛОК IP (ТАЙМАУТ)':<22} | {name}"
    except ConnectionResetError:
        return is_garant, False, f"{ip:<16} | {'-':<11} | {'СБРОС IP':<22} | {name}"
    except Exception:
        return is_garant, False, f"{ip:<16} | {'-':<11} | {'ОШИБКА TCP':<22} | {name}"

    try:
        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(raw, server_hostname=host)
        tls.settimeout(4)
    except socket.timeout:
        raw.close()
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'TLS_TIMEOUT':<22} | {name}"
    except ConnectionResetError:
        raw.close()
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'TLS_RESET':<22} | {name}"
    except ssl.SSLError:
        raw.close()
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'ОШИБКА SSL':<22} | {name}"
    except Exception:
        raw.close()
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'ОШИБКА TLS':<22} | {name}"

    try:
        pad_hdr = "A" * 24000
        payload = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"X-Pad: {pad_hdr}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")

        tls.sendall(payload)
        resp = tls.recv(256)
        tls.close()

        if resp:
            return is_garant, True, f"{ip:<16} | {tcp_ms:<11} | {'OK':<22} | {name}"
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'ПУСТОЙ ОТВЕТ':<22} | {name}"
    except socket.timeout:
        tls.close()
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'ФРИЗ 16-20 КБ':<22} | {name}"
    except ConnectionResetError:
        tls.close()
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'СБРОС ПОТОКА':<22} | {name}"
    except Exception:
        tls.close()
        return is_garant, False, f"{ip:<16} | {tcp_ms:<11} | {'ОШИБКА ПЕРЕДАЧИ':<22} | {name}"


def recv_exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def do_rtmp_handshake_rtt(sock):
    c0_c1 = b"\x03" + os.urandom(1536)
    t_hs = time.perf_counter()
    sock.sendall(c0_c1)
    reply = recv_exact(sock, 3073)
    rtt_ms = round((time.perf_counter() - t_hs) * 1000, 1)
    if reply and len(reply) == 3073 and reply[0] == 3:
        return rtt_ms
    return None


def check_stream_node(item):
    ip, sources, sni_host, is_twitch = item
    src_str = ", ".join(sources)

    # 1. RTMPS:443
    ms_443 = None
    st_443 = "ОШИБКА"
    try:
        raw = socket.create_connection((ip, 443), timeout=4)
        try:
            ctx = ssl.create_default_context()
            tls = ctx.wrap_socket(raw, server_hostname=sni_host)
            tls.settimeout(4)
            try:
                rtt = do_rtmp_handshake_rtt(tls)
                if rtt is not None:
                    tls.sendall(b"\x00" * 32768)
                    ms_443 = rtt
                    st_443 = "OK"
                else:
                    st_443 = "БЛОК RTMP"
            except socket.timeout:
                st_443 = "ФРИЗ 32КБ"
            except ConnectionResetError:
                st_443 = "СБРОС"
            finally:
                tls.close()
        except socket.timeout:
            raw.close()
            st_443 = "БЛОК SNI"
        except ConnectionResetError:
            raw.close()
            st_443 = "СБРОС SNI"
        except ssl.SSLError:
            raw.close()
            st_443 = "ОШИБКА SSL"
    except socket.timeout:
        st_443 = "БЛОК IP"
    except ConnectionResetError:
        st_443 = "СБРОС IP"
    except Exception:
        st_443 = "НЕДОСТУПЕН"

    # 2. RTMP:1935
    ms_1935 = None
    st_1935 = "ОШИБКА"
    try:
        with socket.create_connection((ip, 1935), timeout=4) as raw:
            raw.settimeout(4)
            rtt = do_rtmp_handshake_rtt(raw)
            if rtt is not None:
                raw.sendall(b"\x00" * 32768)
                ms_1935 = rtt
                st_1935 = "OK"
            else:
                st_1935 = "БЛОК RTMP"
    except socket.timeout:
        st_1935 = "ТАЙМАУТ"
    except ConnectionResetError:
        st_1935 = "СБРОС"
    except Exception:
        st_1935 = "НЕДОСТУПЕН"

    p443 = f"{ms_443}" if ms_443 is not None else "-"
    p1935 = f"{ms_1935}" if ms_1935 is not None else "-"
    ping_col = f"{p443} / {p1935} мс" if (ms_443 or ms_1935) else "-"

    if st_443 == "OK" and st_1935 == "OK":
        status_col = "OK"
    else:
        status_col = f"443:{st_443} | 1935:{st_1935}"

    line = f"{ip:<16} | {ping_col:<17} | {status_col:<22} | {src_str}"
    return is_twitch, ms_443, ms_1935, ip, src_str, line


if __name__ == "__main__":
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out_print(f"=== АУДИТ DNS, СЕРВИСОВ И СТРИМИНГА ({now_str}) ===")

    # 1. DNS
    col_dns_st = "Статус\\Найдено"
    out_print("\n--- 1. DNS-СЕРВЕРЫ ---")
    out_print(f"{'DNS адрес':<16} | {col_dns_st:<22} | DNS сервер")
    ip_sources = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        futures = [pool.submit(check_single_dns, item) for item in DNS_SERVERS]
        for fut in futures:
            line, name, s_ips = fut.result()
            out_print(line)
            if s_ips:
                base_name = name.replace(" Alt", "")
                for ip in s_ips:
                    if ip not in ip_sources:
                        ip_sources[ip] = []
                    if base_name not in ip_sources[ip]:
                        ip_sources[ip].append(base_name)

    # 2. Веб-сервисы и CDN
    out_print("\n--- 2. ВЕБ-СЕРВИСЫ И CDN ---")
    out_print(f"{'IP адрес':<16} | {'Пинг':<11} | {'Статус':<22} | Сервис")
    raw_web_results = []
    garant_alive = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures_web = [pool.submit(test_web_single, item) for item in WEB_AUDIT_TARGETS]
        for fut in futures_web:
            is_g, is_ok, row_str = fut.result()
            if is_g and is_ok:
                garant_alive = True
            raw_web_results.append(row_str)

    for row in raw_web_results:
        if "TLS_TIMEOUT" in row:
            repl = "БЛОК SNI" if garant_alive else "СБОЙ СВЯЗИ"
            row = row.replace(f"{'TLS_TIMEOUT':<22}", f"{repl:<22}")
        elif "TLS_RESET" in row:
            repl = "СБРОС SNI" if garant_alive else "СБРОС СВЯЗИ"
            row = row.replace(f"{'TLS_RESET':<22}", f"{repl:<22}")
        out_print(row)

    # 3. Серверы приёма стрима
    out_print("\n--- 3. СЕРВЕРЫ ПРИЁМА СТРИМА ---")
    out_print(f"{'IP адрес':<16} | {'Пинг (443/1935)':<17} | {'Статус':<22} | DNS сервер")

    stream_tasks = []
    seen_tw_ips = set()
    for tw_name, tw_dom in TWITCH_INGEST_DOMAINS:
        try:
            tw_ip = socket.gethostbyname(tw_dom)
            if tw_ip not in seen_tw_ips:
                seen_tw_ips.add(tw_ip)
                stream_tasks.append((tw_ip, [tw_name], tw_dom, True))
        except Exception:
            out_print(f"{'-':<16} | {'-':<17} | {'ОШИБКА DNS':<22} | {tw_name}")

    for ip, sources in ip_sources.items():
        stream_tasks.append((ip, sources, YT_STREAM_DOMAINS[0], False))

    working_yt_443 = []
    working_yt_1935 = []
    working_tw = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures_stream = [pool.submit(check_stream_node, t) for t in stream_tasks]
        for fut in futures_stream:
            is_tw, ms443, ms1935, ip, src_str, line = fut.result()
            out_print(line)
            if is_tw:
                working_tw.append((ms443, ms1935, ip, src_str))
            else:
                if ms443 is not None:
                    working_yt_443.append((ms443, ip, src_str))
                if ms1935 is not None:
                    working_yt_1935.append((ms1935, ip, src_str))

    working_yt_443.sort()
    working_yt_1935.sort()

    # 4. Итоги
    out_print("\n=== ТОП СЕРВЕРОВ И СТРОКИ ДЛЯ HOSTS ===")
    if working_tw:
        out_print("Twitch:")
        for ms443, ms1935, ip, src in working_tw:
            p_str = f"443: {ms443} мс" if ms443 else "443: БЛОК"
            p19_str = f"1935: {ms1935} мс" if ms1935 else "1935: БЛОК"
            out_print(f"  {ip:<16} | {p_str}, {p19_str} | {src}")

    if working_yt_443:
        out_print("\nYouTube RTMPS (443):")
        for ms, ip, src in working_yt_443[:3]:
            out_print(f"  {ip:<16} | {ms:>5} мс | {src}")
        b1 = working_yt_443[0][1]
        b2 = working_yt_443[1][1] if len(working_yt_443) > 1 else b1
        out_print(f"\n{b1} {YT_STREAM_DOMAINS[0]}")
        out_print(f"{b2} {YT_STREAM_DOMAINS[1]}")
    else:
        out_print("\nYouTube RTMPS (443): заблокирован по SNI (используйте zapret или порт 1935)")

    if working_yt_1935:
        out_print("\nYouTube RTMP (1935):")
        for ms, ip, src in working_yt_1935[:3]:
            out_print(f"  {ip:<16} | {ms:>5} мс | {src}")
        r1 = working_yt_1935[0][1]
        r2 = working_yt_1935[1][1] if len(working_yt_1935) > 1 else r1
        out_print(f"\n{r1} {YT_STREAM_DOMAINS[2]}")
        out_print(f"{r2} {YT_STREAM_DOMAINS[3]}")

    report_name = f"net_audit_{datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.txt"
    try:
        with open(report_name, "w", encoding="utf-8") as rf:
            rf.write("\n".join(log_lines))
        print(f"\n[OK] Отчёт сохранён: {report_name}")
    except Exception as e:
        print(f"\n[WARN] Ошибка сохранения лога: {e}")

    input("\nГотово. Нажмите Enter для выхода...")
