import socket
import urllib.parse
import logging
from app.config import ConfigModule


class NetworkInteractionModule:
    """Отвечает за низкоуровневую работу с сокетами ОС и разбор HTTP-протокола."""

    def __init__(self, blocker_logger, signature_analyzer):
        self.blocker_logger = blocker_logger
        self.signature_analyzer = signature_analyzer

    @staticmethod
    def parse_http_request(raw_request):
        """Выполняет разбор байтового потока сессии для выделения параметров."""
        params = {}
        path = "/"
        try:
            request_str = raw_request.decode('utf-8', errors='ignore')
            lines = request_str.split("\r\n")
            if not lines or lines[0] == "":
                return params, path, request_str

            start_line = lines[0]
            parts = start_line.split(" ")
            if len(parts) >= 2:
                path = parts[1]
                parsed_url = urllib.parse.urlparse(path)
                get_params = urllib.parse.parse_qs(parsed_url.query)
                for k, v in get_params.items():
                    params[k] = v

            body_idx = -1
            for i, line in enumerate(lines):
                if line == "":
                    body_idx = i + 1
                    break

            if body_idx != -1 and body_idx < len(lines):
                body_str = "\r\n".join(lines[body_idx:])
                post_params = urllib.parse.parse_qs(body_str)
                for k, v in post_params.items():
                    if k in params:
                        params[k].extend(v)
                    else:
                        params[k] = v

        except Exception as e:
            logging.error(f"Ошибка синтаксического разбора HTTP: {e}")
        return params, path, request_str

    @staticmethod
    def _force_connection_close(request_text):
        """Корректная замена/добавление заголовка Connection: close строго в блоке заголовков HTTP."""
        parts = request_text.split("\r\n\r\n", 1)
        headers_part = parts[0]
        body_part = parts[1] if len(parts) > 1 else ""

        header_lines = headers_part.split("\r\n")
        conn_found = False
        new_headers = []

        for line in header_lines:
            if line.lower().startswith("connection:"):
                new_headers.append("Connection: close")
                conn_found = True
            else:
                new_headers.append(line)

        if not conn_found:
            new_headers.append("Connection: close")

        return "\r\n".join(new_headers) + "\r\n\r\n" + body_part

    def handle_client(self, client_socket, client_addr):
        """Обеспечивает чтение данных, маршрутизацию трафика и закрытие сессий."""
        client_socket.settimeout(ConfigModule.SOCKET_TIMEOUT)
        target_socket = None
        try:
            raw_request = client_socket.recv(16384)
            if not raw_request:
                return

            params, path, request_text = self.parse_http_request(raw_request)

            if ConfigModule.WAF_MODE == "A":
                is_attack, raw_v, norm_v, pattern = self.signature_analyzer.process_incoming_params_mode_a(params)
            else:
                is_attack, raw_v, norm_v, pattern = self.signature_analyzer.process_incoming_params_mode_b(
                    params, ConfigModule.MAX_RECURSION_DEPTH
                )

            if is_attack:
                self.blocker_logger.block_client(
                    client_socket, ConfigModule.WAF_MODE, client_addr, raw_v, norm_v, pattern, path
                )
                return

            request_text = self._force_connection_close(request_text)

            target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target_socket.settimeout(ConfigModule.SOCKET_TIMEOUT)
            target_socket.connect((ConfigModule.TARGET_HOST, ConfigModule.TARGET_PORT))
            target_socket.sendall(request_text.encode('utf-8', errors='ignore'))

            while True:
                chunk = target_socket.recv(8192)
                if not chunk:
                    break
                client_socket.sendall(chunk)

        except socket.timeout:
            pass
        except Exception as e:
            if ConfigModule.WAF_MODE == "A":
                print(f"[ERROR] Ошибка обработки в Режиме А: {e}")
            else:
                logging.error(f"Исключение при обработке клиента {client_addr}: {e}")
        finally:
            if target_socket:
                try:
                    target_socket.close()
                except Exception:
                    pass
            try:
                client_socket.close()
            except Exception:
                pass
