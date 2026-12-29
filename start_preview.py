"""
CryptoKB 本地与局域网多设备预览服务器
运行后会输出本机地址与局域网 IP，方便在电脑、iPad 与手机上实时测试响应式自适应效果。
"""

from __future__ import annotations
import functools
import http.server
import socket
import socketserver
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent / "site"
PORT = 8080


def get_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def main() -> None:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(SITE_DIR))
    with socketserver.TCPServer(("0.0.0.0", PORT), handler) as httpd:
        lan_ip = get_lan_ip()
        print("CryptoKB 预览服务已启动（按 Ctrl+C 停止）：")
        print(f"  本机访问:   http://localhost:{PORT}")
        print(f"  局域网设备: http://{lan_ip}:{PORT}  (手机/平板同 Wi-Fi 可直连)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n已停止预览服务。")


if __name__ == "__main__":
    main()
