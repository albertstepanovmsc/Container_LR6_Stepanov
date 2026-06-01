"""
Конфигурация приложения logs_checker
Автор: Степанов А.И.
"""

# ========== БЛОК 1: ИМПОРТ БИБЛИОТЕК ==========
from django.apps import AppConfig


# ========== БЛОК 2: КОНФИГУРАЦИЯ ==========
class LogsCheckerConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'logs_checker'
    verbose_name = 'Проверка безопасности хранилища больших данных'