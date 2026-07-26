import logging
import sys


class ConfigModule:
    """Управляющий модуль параметров развертывания и конфигурации системы."""

    PROXY_HOST = "0.0.0.0"
    PROXY_PORT = 8888
    TARGET_HOST = "127.0.0.1"
    TARGET_PORT = 80
    SOCKET_TIMEOUT = 5.0
    WAF_MODE = "B"
    MAX_RECURSION_DEPTH = 5
    LOG_FILE = "proxy_security.log"

    @classmethod
    def setup_logging(cls):
        """Инициализация глобальной конфигурации системы регистрации инцидентов."""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s [%(levelname)s] %(message)s',
            handlers=[
                logging.FileHandler(cls.LOG_FILE, encoding="utf-8"),
                logging.StreamHandler(sys.stdout)
            ]
        )
