import threading
import logging


class BlockerLoggerModule:
    """Осуществляет функции защиты, генерации ответов блокировки и потокобезопасного аудита."""

    def __init__(self):
        self._log_lock = threading.Lock()

    def generate_403_response(self, mode, path=None):
        """Формирует валидный заголовок и тело HTTP-ответа 403 Forbidden."""
        if mode == "A":
            html_content = "Запрос заблокирован WAF (Режим А)."
            response = (
                "HTTP/1.1 403 Forbidden\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n"
                f"Content-Length: {len(html_content.encode('utf-8'))}\r\n"
                "Connection: close\r\n\r\n"
                + html_content
            )
        else:
            html_content = (
                "<html><head><title>403 Forbidden</title></head>"
                "<body style='font-family:Arial,sans-serif;text-align:center;margin-top:100px;'>"
                "<h1 style='color:red;'>WAF Блокировка: Доступ отклонен</h1>"
                "<p>В вашем запросе обнаружены признаки сетевой атаки (SQL-инъекция).</p>"
                "<p>Инцидент безопасности зафиксирован в журнале аудита.</p>"
                "</body></html>"
            )
            response = (
                "HTTP/1.1 403 Forbidden\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(html_content.encode('utf-8'))}\r\n"
                "Connection: close\r\n\r\n"
                + html_content
            )
        return response.encode('utf-8')

    def log_incident(self, mode, client_addr, raw_v=None, norm_v=None, pattern=None, path=None):
        """Потокобезопасная запись инцидентов ИБ в консоль и файл журнала."""
        with self._log_lock:
            if mode == "A":
                print(f"[BLOCK] Режим А зафиксировал атаку в сырых данных на пути: {path}")
                logging.warning(f"РЕЖИМ А | БЛОКИРОВКА | Источник: {client_addr[0]} | Путь: {path}")
            else:
                logging.warning(
                    f"АТАКА ЗАБЛОКИРОВАНА | Источник: {client_addr[0]} | "
                    f"Исходный вектор: '{raw_v}' | Нормализовано: '{norm_v}' | Сигнатура: '{pattern}'"
                )

    def block_client(self, client_socket, mode, client_addr, raw_v=None, norm_v=None, pattern=None, path=None):
        """Исполняет процедуру экстренной терминации сессии нарушителя."""
        self.log_incident(mode, client_addr, raw_v, norm_v, pattern, path)
        try:
            client_socket.sendall(self.generate_403_response(mode, path))
        except Exception as e:
            logging.error(f"Ошибка отправки пакета блокировки: {e}")
