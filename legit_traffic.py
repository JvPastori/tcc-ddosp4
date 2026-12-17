#!/usr/bin/env python3
"""
legit_traffic.py - Gerador de trafego legitimo (baseline) para medir o
impacto da mitigacao no usuario normal.

Deve ser executado DENTRO do host cliente legitimo (h1) na topologia
Mininet, de preferencia em paralelo com o attack.py rodando em h2.

No Mininet CLI:

    mininet> h1 python3 legit_traffic.py --target 10.0.0.3 --rate 10 --duration 60 --log legit_log.csv

O script mede o RTT (round-trip time) de cada pacote ICMP e salva num
CSV, para depois voce plotar o grafico de latencia (Secao 6.3 do
capitulo de Resultados) comparando cenario com e sem mitigacao.

Alternativa mais simples (sem instalar nada extra): usar o comando
'ping' padrao do Linux direto no Mininet CLI, que ja mostra o RTT:

    mininet> h1 ping -i 0.2 -c 100 10.0.0.3 > ping_log.txt
"""

import argparse
import csv
import time

from scapy.all import IP, ICMP, sr1


def main():
    parser = argparse.ArgumentParser(description="Gerador de trafego legitimo (baseline) - TCC")
    parser.add_argument("--target", required=True, help="IP do host servidor (ex: 10.0.0.3)")
    parser.add_argument("--rate", type=float, default=10, help="Pacotes por segundo (padrao: 10)")
    parser.add_argument("--duration", type=int, default=60, help="Duracao em segundos (padrao: 60)")
    parser.add_argument("--log", default="legit_log.csv", help="Arquivo CSV de saida com os RTTs")
    args = parser.parse_args()

    interval = 1.0 / args.rate
    end_time = time.time() + args.duration
    sent = 0
    lost = 0

    print(f"[+] Enviando trafego legitimo (ICMP) para {args.target}")
    print(f"[+] Taxa: {args.rate} pps | Duracao: {args.duration}s")
    print(f"[+] Log de RTT sendo salvo em: {args.log}\n")

    with open(args.log, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "seq", "rtt_ms", "status"])

        seq = 0
        try:
            while time.time() < end_time:
                t0 = time.time()
                pkt = IP(dst=args.target) / ICMP()
                reply = sr1(pkt, timeout=1, verbose=False)
                rtt_ms = (time.time() - t0) * 1000
                sent += 1

                if reply is None:
                    lost += 1
                    writer.writerow([f"{t0:.3f}", seq, "", "perdido"])
                    print(f"[seq={seq}] PERDIDO")
                else:
                    writer.writerow([f"{t0:.3f}", seq, f"{rtt_ms:.2f}", "ok"])
                    print(f"[seq={seq}] RTT = {rtt_ms:.2f} ms")

                seq += 1
                time.sleep(max(0, interval - (time.time() - t0)))
        except KeyboardInterrupt:
            print("\n[!] Interrompido manualmente.")

    perda_pct = (lost / sent * 100) if sent > 0 else 0
    print("\n[+] Trafego legitimo finalizado.")
    print(f"[+] Pacotes enviados: {sent} | Perdidos: {lost} ({perda_pct:.1f}%)")
    print(f"[+] Log salvo em: {args.log}")


if __name__ == "__main__":
    main()
