import re
from app.normalization import NormalizationModule


class SignatureAnalysisModule:
    """Содержит базу скомпилированных регулярных выражений и методы детекции."""

    def __init__(self):
        self.signatures = [
            re.compile(r"union\s+select"),
            re.compile(r"select\s+.*?\s+from"),
            re.compile(r"insert\s+into"),
            re.compile(r"update\s+.*?\s+set"),
            re.compile(r"drop\s+table"),
            re.compile(r"or\s+\d+=\d+"),
            re.compile(r"and\s+\d+=\d+"),
            re.compile(r"or\s+'[^']+'='[^']+'"),
            re.compile(r"and\s+'[^']+'='[^']+'"),
            re.compile(r"benchmark\s*\(.*?\)"),
            re.compile(r"sleep\s*\(.*?\)")
        ]
        self.raw_signatures = [
            re.compile(sig.pattern, re.IGNORECASE) for sig in self.signatures
        ]

    def process_incoming_params_mode_a(self, params_dict):
        """Логика проверки параметров БЕЗ нормализации (Режим А)."""
        for param_name, param_values in params_dict.items():
            for raw_value in param_values:
                for sig in self.raw_signatures:
                    if sig.search(raw_value):
                        return True, raw_value, raw_value, sig.pattern
        return False, None, None, None

    def process_incoming_params_mode_b(self, params_dict, max_depth):
        """Логика проверки параметров С предварительной НОРМАЛИЗАЦИЕЙ (Режим Б)."""
        for param_name, param_values in params_dict.items():
            for val in param_values:
                norm_val = NormalizationModule.normalize_value(val, max_depth)
                for sig in self.signatures:
                    if sig.search(norm_val):
                        return True, val, norm_val, sig.pattern
        return False, None, None, None
