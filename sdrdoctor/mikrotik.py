"""RouterOS 7 script that mirrors `sdr-analyse monitor`.

From a PC the useful LAN probe is a ping to x.x.x.1. The MikroTik usually *is*
that address, so the script pings it only when .1 is someone else, and always
pings the ISP gateway (first hop) plus the same anchors. Relay IPs are filled
in by `sdr-analyse mikrotik` after a quick probe — they go stale, the rest does not.
"""
from __future__ import annotations

import ipaddress

_TEMPLATE = r"""# sdr-loss.rsc — потери за минуту: локалка (x.x.x.1), шлюз провайдера, опорные узлы.
# RouterOS 7. Залить файл в Files и выполнить:  /import file-name=sdr-loss.rsc
# Повторный импорт обновляет скрипт и не плодит планировщик.
# Планировщик запускает замер раз в минуту. С ПК то же делает `sdr-analyse monitor`
# (пинг до x.x.x.1 раз в секунду). Если микротик сам является x.x.x.1, пинг до
# себя ничего не покажет — тогда пишется шлюз провайдера (uplink).
# Релеи SDR дописывает команда `sdr-analyse mikrotik` (IP релеев со временем меняются).
# Лог:  /log print where message~"sdr-loss"    и файл sdr-loss.log

/system script
:if ([:len [find where name="sdr-loss"]] > 0) do={ remove [find where name="sdr-loss"] }
add name="sdr-loss" policy=read,write,test,ftp comment="sdr-analyse: потери за минуту" source={
    :local countMain 30
    :local countOther 10
    :local logfile "sdr-loss.log"
    :local targets [:toarray ""]

__RELAYS__
    :local gw ""
    :local ids [:toarray ""]
    :do {
        :set ids [/ip route find where dst-address="0.0.0.0/0" and active and routing-table=main]
    } on-error={ :set ids [:toarray ""] }
    :if ([:len $ids] = 0) do={
        :do {
            :set ids [/ip route find where dst-address="0.0.0.0/0" and active]
        } on-error={}
    }
    :if ([:len $ids] > 0) do={
        :do { :set gw [/ip route get [:pick $ids 0] gateway] } on-error={ :set gw "" }
    }
    :if ([:len $gw] > 0) do={
        :local cut [:find $gw "%"]
        :if ([:typeof $cut] != "nil") do={ :set gw [:pick $gw 0 $cut] }
        :if ([:typeof [:find $gw "."]] != "nil") do={
            :set ($targets->"uplink") $gw
        }
    }

    :local lan ""
    :local ownsDot1 false
    :foreach id in=[/ip address find] do={
        :local raw [/ip address get $id address]
        :local slash [:find $raw "/"]
        :local ip $raw
        :if ([:typeof $slash] != "nil") do={ :set ip [:pick $raw 0 $slash] }
        :local o1 0
        :local o2 0
        :do {
            :local p1 [:find $ip "."]
            :set o1 [:tonum [:pick $ip 0 $p1]]
            :local rest [:pick $ip ($p1 + 1) [:len $ip]]
            :local p2 [:find $rest "."]
            :set o2 [:tonum [:pick $rest 0 $p2]]
        } on-error={}
        :local priv false
        :if ($o1 = 10) do={ :set priv true }
        :if ($o1 = 192 && $o2 = 168) do={ :set priv true }
        :if ($o1 = 172 && $o2 >= 16 && $o2 <= 31) do={ :set priv true }
        :if ($priv) do={
            :local rest $ip
            :local prefix ""
            :while ([:typeof [:find $rest "."]] != "nil") do={
                :local p [:find $rest "."]
                :set prefix ($prefix . [:pick $rest 0 $p] . ".")
                :set rest [:pick $rest ($p + 1) [:len $rest]]
            }
            :local dot1 ($prefix . "1")
            :if ($ip = $dot1) do={
                :set ownsDot1 true
            } else={
                :if ([:len $lan] = 0) do={ :set lan $dot1 }
            }
        }
    }
    :if ([:len $lan] > 0) do={
        :set ($targets->"lan") $lan
    } else={
        :if ($ownsDot1) do={
            :global sdrLossNotedLan
            :if ([:typeof $sdrLossNotedLan] = "nothing") do={
                :global sdrLossNotedLan 1
                :log warning "sdr-loss: x.x.x.1 — это сам микротик, пинг до себя ничего не покажет. Меряю шлюз провайдера (uplink)."
            }
        }
    }

    :set ($targets->"cloudflare") "1.1.1.1"
    :set ($targets->"google") "8.8.8.8"
    :set ($targets->"yandex") "77.88.8.8"

    :local primary "cloudflare"
    :if ([:typeof ($targets->"uplink")] = "str") do={ :set primary "uplink" }
    :if ([:typeof ($targets->"lan")] = "str") do={ :set primary "lan" }

    :local buf ""
    :global sdrLossBuf
    :if ([:typeof $sdrLossBuf] != "nothing") do={ :set buf $sdrLossBuf }
    :local stamp ([/system clock get date] . " " . [/system clock get time])

    :foreach name,addr in=$targets do={
        :if ([:len $addr] > 0) do={
            :local n $countOther
            :local gap "200ms"
            :if ($name = $primary) do={
                :set n $countMain
                :set gap "1s"
            }
            :do {
                :local p [/ping address=$addr count=$n interval=$gap as-value]
                :local line ($stamp . " " . $name . " " . $addr . " loss=" . ($p->"packet-loss") . "% sent=" . ($p->"sent") . " recv=" . ($p->"received") . " avg=" . ($p->"avg-rtt"))
                :log info ("sdr-loss " . $line)
                :set buf ($buf . $line . "\r\n")
            } on-error={
                :log warning ("sdr-loss " . $stamp . " " . $name . " " . $addr . " ping failed")
            }
        }
    }

    :if ([:len $buf] > 32000) do={
        :set buf [:pick $buf ([:len $buf] - 24000) [:len $buf]]
    }
    :global sdrLossBuf
    :set sdrLossBuf $buf
    :do {
        :if ([:len [/file find where name=$logfile]] = 0) do={
            /file add name=$logfile contents=""
        }
        /file set [/file find where name=$logfile] contents=$buf
    } on-error={
        :log warning "sdr-loss: не удалось записать sdr-loss.log (смотри /log)"
    }
}

/system scheduler
:if ([:len [find where name="sdr-loss"]] = 0) do={
    add name="sdr-loss" interval=1m on-event="sdr-loss" policy=read,write,test,ftp comment="sdr-analyse: потери раз в минуту"
}
"""


def _relay_name(code: str) -> str:
    safe = "".join(ch for ch in code.lower() if ch.isalnum())[:16]
    if not safe or safe[0].isdigit():
        safe = "p" + safe
    return f"pop-{safe}"


def relay_lines(relays: list[tuple[str, str]] | None) -> str:
    lines = []
    seen: set[str] = set()
    for code, ip in relays or []:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not isinstance(addr, ipaddress.IPv4Address):
            continue
        name = _relay_name(code)
        if name in seen:
            continue
        seen.add(name)
        lines.append(f'    :set ($targets->"{name}") "{addr}"')
    if not lines:
        return "    # Релеи SDR: сгенерируйте файл командой `sdr-analyse mikrotik`."
    return "\n".join(lines)


def render_rsc(relays: list[tuple[str, str]] | None = None) -> str:
    body = _TEMPLATE.replace("__RELAYS__", relay_lines(relays))
    if body.count("{") != body.count("}"):
        raise RuntimeError("скрипт MikroTik: не сошлись скобки")
    return body
