import socket
import threading
import logging


class ThreadDispatcher:
    """Управляет пулом конкурентных потоков выполнения для параллельной обработки сессий."""

    def __init__(self, network_module):
        self.network_module = network_module

    def dispatch(self, server_socket):
        """Бесконечный цикл фиксации подключений и инстанцирования независимых потоков."""
        server_socket.settimeout(1.0)
        while True:
            try:
                try:
                    client_conn, client_addr = server_socket.accept()
                except socket.timeout:
                    continue

                t = threading.Thread(
                    target=self.network_module.handle_client,
                    args=(client_conn, client_addr)
                )
                t.daemon = True
                t.start()
            except KeyboardInterrupt:
                logging.info("Остановка прокси-сервера по сигналу оператора.")
                break
            except Exception as e:
                logging.error(f"Ошибка диспетчера потоков: {e}")
