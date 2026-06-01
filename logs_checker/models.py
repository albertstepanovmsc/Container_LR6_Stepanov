"""
Модели базы данных для контейнера безопасности хранилища больших данных
Вариант №1 - Угроза неконтролируемого копирования данных
Автор: Степанов А.И.
"""

# ========== БЛОК 1: ИМПОРТ БИБЛИОТЕК ==========
from django.db import models
from django.utils import timezone
import re


# ========== БЛОК 2: МОДЕЛЬ ПРОТОКОЛА БЕЗОПАСНОСТИ ==========
class SecurityProtocol(models.Model):
    """
    Модель протокола безопасности.
    Определяет критерии проверки для выявления неконтролируемого копирования.
    """
    SEVERITY_CHOICES = [
        ('CRITICAL', 'Критический'),
        ('WARNING', 'Предупреждение'),
        ('INFO', 'Информационный'),
    ]

    protocol_id = models.CharField(max_length=20, unique=True, verbose_name="ID протокола")
    name = models.CharField(max_length=200, verbose_name="Название протокола")
    description = models.TextField(verbose_name="Описание")
    rule_pattern = models.CharField(max_length=500, verbose_name="Правило проверки")
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default='WARNING', verbose_name="Критичность")
    remediation = models.TextField(verbose_name="Рекомендация по устранению")
    is_active = models.BooleanField(default=True, verbose_name="Активен")

    class Meta:
        verbose_name = "Протокол безопасности"
        verbose_name_plural = "Протоколы безопасности"

    def __str__(self):
        return f"{self.protocol_id}: {self.name}"


# ========== БЛОК 3: МОДЕЛЬ ЗАПИСИ ЛОГА ==========
class LogEntry(models.Model):
    """
    Модель записи лога операций с хранилищем больших данных.
    """
    OPERATION_CHOICES = [
        ('read', 'Чтение'),
        ('copy', 'Копирование'),
        ('write', 'Запись'),
        ('delete', 'Удаление'),
    ]

    timestamp = models.DateTimeField(verbose_name="Время операции")
    user = models.CharField(max_length=100, verbose_name="Пользователь")
    operation = models.CharField(max_length=20, choices=OPERATION_CHOICES, verbose_name="Операция")
    size_mb = models.FloatField(default=0, verbose_name="Размер (МБ)")
    source = models.CharField(max_length=500, blank=True, verbose_name="Источник")
    destination = models.CharField(max_length=500, blank=True, verbose_name="Назначение")

    class Meta:
        verbose_name = "Запись лога"
        verbose_name_plural = "Записи логов"
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} | {self.user} | {self.operation}"


# ========== БЛОК 4: МОДЕЛЬ ПРОТОКОЛА ТЕСТИРОВАНИЯ ==========
class TestProtocol(models.Model):
    """
    Модель протокола тестирования проверки логов.
    """
    STATUS_CHOICES = [
        ('SUCCESS', 'Успешно'),
        ('WARNING', 'С предупреждениями'),
        ('FAILED', 'Провален'),
        ('IN_PROGRESS', 'В процессе'),
    ]

    protocol_number = models.CharField(max_length=50, unique=True, verbose_name="Номер протокола")
    test_date = models.DateTimeField(default=timezone.now, verbose_name="Дата проверки")
    file_name = models.CharField(max_length=255, verbose_name="Имя файла")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='IN_PROGRESS', verbose_name="Статус")
    risk_score = models.FloatField(default=0.0, verbose_name="Оценка риска (0-100)")
    compliance_percent = models.FloatField(default=0.0, verbose_name="Процент соответствия")
    critical_findings = models.IntegerField(default=0, verbose_name="Критические нарушения")
    warning_findings = models.IntegerField(default=0, verbose_name="Предупреждения")
    total_checks = models.IntegerField(default=0, verbose_name="Всего проверок")
    recommendations = models.TextField(blank=True, verbose_name="Рекомендации")

    class Meta:
        verbose_name = "Протокол тестирования"
        verbose_name_plural = "Протоколы тестирования"
        ordering = ['-test_date']

    def __str__(self):
        return f"Протокол №{self.protocol_number}"

    def generate_protocol_number(self):
        """Генерирует уникальный номер протокола в формате LOGSEC-YYYYMMDD-XXXX"""
        date_str = timezone.now().strftime("%Y%m%d")
        count = TestProtocol.objects.filter(
            protocol_number__startswith=f"LOGSEC-{date_str}"
        ).count()
        return f"LOGSEC-{date_str}-{count+1:04d}"

    def save(self, *args, **kwargs):
        if not self.protocol_number:
            self.protocol_number = self.generate_protocol_number()
        super().save(*args, **kwargs)


# ========== БЛОК 5: МОДЕЛЬ НАРУШЕНИЯ ==========
class Finding(models.Model):
    """
    Модель выявленного нарушения безопасности.
    """
    SEVERITY_CHOICES = [
        ('CRITICAL', 'Критический'),
        ('WARNING', 'Предупреждение'),
        ('INFO', 'Информационный'),
    ]

    protocol = models.ForeignKey(TestProtocol, on_delete=models.CASCADE, related_name='findings', verbose_name="Протокол")
    violated_protocol_id = models.CharField(max_length=20, verbose_name="ID нарушенного протокола")
    user = models.CharField(max_length=100, verbose_name="Пользователь")
    message = models.TextField(verbose_name="Описание нарушения")
    remediation = models.TextField(verbose_name="Рекомендация")
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, verbose_name="Критичность")
    detection_time = models.DateTimeField(auto_now_add=True, verbose_name="Время обнаружения")

    class Meta:
        verbose_name = "Нарушение"
        verbose_name_plural = "Нарушения"
        ordering = ['-severity', '-detection_time']

    def __str__(self):
        return f"[{self.severity}] {self.user}: {self.message[:50]}"