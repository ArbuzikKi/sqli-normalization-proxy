import socket
import logging

from app.config import ConfigModule
from app.logger import BlockerLoggerModule
from app.signatures import SignatureAnalysisModule
from app.network import NetworkInteractionModule
from app.dispatcher import ThreadDispatcher


def main():
    ConfigModule.setup_logging()

    blocker_logger = BlockerLoggerModule()
    signature_analyzer = SignatureAnalysisModule()
    network_module = NetworkInteractionModule(blocker_logger, signature_analyzer)
    dispatcher = ThreadDispatcher(network_module)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((ConfigModule.PROXY_HOST, ConfigModule.PROXY_PORT))
    server.listen(100)

    logging.info(f"Защитный HTTP-прокси запущен на {ConfigModule.PROXY_HOST}:{ConfigModule.PROXY_PORT}")
    if ConfigModule.WAF_MODE == "A":
        print(f"[*] Защитный прокси-сервер запущен на {ConfigModule.PROXY_HOST}:{ConfigModule.PROXY_PORT}")
        print("[*] КОНФИГУРАЦИЯ: Режим А (Входная нормализация параметров ОТКЛЮЧЕНА)")
        print("[*] Ожидание подключений...")
    else:
        logging.info(f"КОНФИГУРАЦИЯ: Режим Б (Многоуровневая нормализация параметров ВКЛЮЧЕНА. Глубина: {ConfigModule.MAX_RECURSION_DEPTH})")
        logging.info(f"Контур фильтрации перенаправляет трафик на {ConfigModule.TARGET_HOST}:{ConfigModule.TARGET_PORT}")

    try:
        dispatcher.dispatch(server)
    finally:
        server.close()


if __name__ == "__main__":
    main()
