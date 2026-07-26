import re
import urllib.parse
import base64


class NormalizationModule:
    """Ядро метода. Реализует композицию операторов очистки трафика."""

    @staticmethod
    def safe_base64_decode(s):
        """Селективное безопасное декодирование Base64 с проверкой структуры алфавита."""
        if not re.match(r'^[A-Za-z0-9+/]+={0,2}$', s) or len(s) % 4 != 0:
            return s
        try:
            decoded_bytes = base64.b64decode(s)
            decoded_str = decoded_bytes.decode('utf-8')
            if all(c.isprintable() or c.isspace() for c in decoded_str):
                return decoded_str
            return s
        except Exception:
            return s

    @classmethod
    def normalize_value(cls, value, max_depth):
        """Реализация многоуровневого последовательного конвейера нормализации строк."""
        if not value:
            return ""

        # Этап 1: Многоуровневое рекурсивное декодирование (Оператор D)
        current_value = value
        for _ in range(max_depth):
            prev_value = current_value
            current_value = urllib.parse.unquote(current_value)
            current_value = cls.safe_base64_decode(current_value)
            if current_value == prev_value:
                break

        # Этап 2: Нейтрализация комментариев через замещение (Оператор C)
        normalized = re.sub(r"/\*!\d*(.*?)\*/", r" \1 ", current_value, flags=re.DOTALL)
        normalized = re.sub(r"/\*.*?\*/", " ", normalized, flags=re.DOTALL)
        normalized = re.sub(r"--.*$", " ", normalized, flags=re.MULTILINE)
        normalized = re.sub(r"#.*$", " ", normalized, flags=re.MULTILINE)

        # Этап 3: Нормализация пробельных символов (Оператор W)
        normalized = re.sub(r"[\t\n\r\v\f]", " ", normalized)
        normalized = re.sub(r"\s+", " ", normalized)

        # Этап 4: Приведение к единому регистру (Оператор L)
        normalized = normalized.lower().strip()

        # Этап 5: Обработка специальных конструкций (Оператор T)
        normalized = normalized.replace('"', "'").replace('`', "'")
        normalized = re.sub(r"\b&&\b", "and", normalized)
        normalized = re.sub(r"\b\|\|\b", "or", normalized)

        return normalized
