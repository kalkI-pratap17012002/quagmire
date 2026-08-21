#!/usr/bin/env python3
"""
Risk-Aware Tarpit -- Phase 3: Target Listener

Run one instance inside each of rw_critical_ns and rw_lowvalue_ns (each
with its own --log-file so attempts are attributed to the right node):
    sudo ip netns exec rw_critical_ns ~/riskengine-env/bin/python3 target_listener.py --log-file critical_listener_log.csv
    sudo ip netns exec rw_lowvalue_ns  ~/riskengine-env/bin/python3 target_listener.py --log-file lowvalue_listener_log.csv

Binds a TCP socket server, sends back a fixed banner to each connection,
then closes it. Logs every connection attempt (source IP, timestamp) to
its CSV log. Runs as a long-lived loop.
"""
import argparse
import csv
import os
import socket
import time

BANNER = b"riskaware-tarpit-lab listener ready\r\n"


def parse_args():
    parser = argparse.ArgumentParser(description="Fixed-banner TCP listener for the risk-aware tarpit lab.")
    parser.add_argument("--bind-ip", default="0.0.0.0", help="IP to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=445, help="Port to listen on (default: 445)")
    parser.add_argument("--log-file", default="listener_log.csv", help="CSV log path (default: listener_log.csv)")
    return parser.parse_args()


def main():
    args = parse_args()

    log_is_new = not os.path.exists(args.log_file)
    log_fh = open(args.log_file, "a", newline="")
    # lineterminator="\n": avoid the default "\r\n", which embeds a
    # trailing \r into the last field and breaks exact-match shell parsing.
    writer = csv.writer(log_fh, lineterminator="\n")
    if log_is_new:
        writer.writerow(["timestamp", "source_ip", "source_port"])
        log_fh.flush()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.bind_ip, args.port))
    server.listen(128)

    print(f"[target_listener] listening on {args.bind_ip}:{args.port}, logging to {args.log_file}")

    try:
        while True:
            conn, addr = server.accept()
            src_ip, src_port = addr[0], addr[1]
            now = time.time()
            print(f"[target_listener] connection from {src_ip}:{src_port}")
            writer.writerow([now, src_ip, src_port])
            log_fh.flush()
            try:
                conn.sendall(BANNER)
            except OSError:
                pass
            finally:
                conn.close()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
        log_fh.close()


if __name__ == "__main__":
    main()
