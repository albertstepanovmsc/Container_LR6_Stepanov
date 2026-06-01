"""
Административная панель для приложения logs_checker
Автор: Степанов А.И.
"""

# ========== БЛОК 1: ИМПОРТ БИБЛИОТЕК ==========
from django.contrib import admin
from .models import SecurityProtocol, LogEntry, TestProtocol, Finding


# ========== БЛОК 2: РЕГИСТРАЦИЯ МОДЕЛИ ПРОТОКОЛА БЕЗОПАСНОСТИ ==========
@admin.register(SecurityProtocol)
class SecurityProtocolAdmin(admin.ModelAdmin):
    list_display = ['protocol_id', 'name', 'severity', 'is_active']
    list_filter = ['severity', 'is_active']
    search_fields = ['protocol_id', 'name']


# ========== БЛОК 3: РЕГИСТРАЦИЯ МОДЕЛИ ЗАПИСЕЙ ЛОГА ==========
@admin.register(LogEntry)
class LogEntryAdmin(admin.ModelAdmin):
    list_display = ['timestamp', 'user', 'operation', 'size_mb']
    list_filter = ['operation', 'user']
    search_fields = ['user', 'source', 'destination']


# ========== БЛОК 4: РЕГИСТРАЦИЯ МОДЕЛИ ПРОТОКОЛА ТЕСТИРОВАНИЯ ==========
@admin.register(TestProtocol)
class TestProtocolAdmin(admin.ModelAdmin):
    list_display = ['protocol_number', 'test_date', 'file_name', 'status', 'risk_score']
    list_filter = ['status', 'test_date']
    search_fields = ['protocol_number', 'file_name']


# ========== БЛОК 5: РЕГИСТРАЦИЯ МОДЕЛИ НАРУШЕНИЙ ==========
@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ['user', 'protocol_id', 'severity', 'detection_time']
    list_filter = ['severity', 'protocol_id']
    search_fields = ['user', 'message']