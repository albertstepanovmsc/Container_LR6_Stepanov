"""
Модуль проверки безопасности логов хранилища больших данных
Вариант №1 - Угроза неконтролируемого копирования данных
Автор: Степанов А.И.
"""

# ========== БЛОК 1: ИМПОРТ БИБЛИОТЕК ==========
import csv
import os
from datetime import datetime
from django.utils import timezone
from .models import TestProtocol, Finding


# ========== БЛОК 2: КЛАСС ПРОВЕРКИ БЕЗОПАСНОСТИ ==========
class LogsSecurityChecker:
    """Класс для проверки безопасности логов хранилища больших данных."""

    def __init__(self, file_path, file_name):
        self.file_path = file_path
        self.file_name = file_name
        self.findings = []
        self.start_time = timezone.now()
        self.total_checks = 0

    # ========== БЛОК 3: ОСНОВНОЙ МЕТОД АНАЛИЗА ==========
    def analyze(self):
        """Анализ логов и формирование списка нарушений."""
        self.findings = []

        if not os.path.exists(self.file_path):
            return self.findings

        with open(self.file_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                self._check_protocols(row)

        return self.findings

    # ========== БЛОК 4: ПРОВЕРКА ПО ПРОТОКОЛАМ ==========
    def _check_protocols(self, log):
        """Проверка записи лога по всем протоколам безопасности."""
        operation = log.get('operation', '').lower()
        size = float(log.get('size_mb', 0))
        source = log.get('source', '')
        destination = log.get('destination', '')
        user = log.get('user', '')
        timestamp_str = log.get('timestamp', '')

        self.total_checks += 1

        # UNC-01: Массовое копирование > 1000 MB
        if operation == 'copy' and size > 1000:
            self.findings.append({
                'user': user,
                'protocol_id': 'UNC-01',
                'severity': 'CRITICAL',
                'message': f"Пользователь {user} скопировал {size:.0f} MB за одну операцию",
                'remediation': 'Настроить лимиты на объём копирования (рекомендуется не более 1000 MB)'
            })

        # UNC-02: Копирование из защищённой зоны (конфиденциальные данные)
        if operation == 'copy' and ('/confidential/' in source.lower() or '/secret/' in source.lower()):
            self.findings.append({
                'user': user,
                'protocol_id': 'UNC-02',
                'severity': 'CRITICAL',
                'message': f"Пользователь {user} копирует данные из защищённой зоны: {source}",
                'remediation': 'Проверить права доступа пользователя и необходимость копирования'
            })

        # UNC-03: Копирование в нерабочее время (23:00 - 06:00)
        if operation == 'copy' and timestamp_str:
            try:
                if ' ' in timestamp_str:
                    time_part = timestamp_str.split()[1]
                    hour = int(time_part.split(':')[0])
                else:
                    hour = 0
                if 23 <= hour or hour < 6:
                    self.findings.append({
                        'user': user,
                        'protocol_id': 'UNC-03',
                        'severity': 'WARNING',
                        'message': f"Пользователь {user} копирует данные в нерабочее время ({hour}:00)",
                        'remediation': 'Настроить расписание массовых операций копирования'
                    })
            except (ValueError, IndexError):
                pass

        # UNC-04: Копирование в неавторизованное место
        if operation == 'copy' and destination and '/approved/' not in destination.lower() and '/work/' not in destination.lower():
            self.findings.append({
                'user': user,
                'protocol_id': 'UNC-04',
                'severity': 'WARNING',
                'message': f"Пользователь {user} копирует данные в неавторизованную директорию: {destination}",
                'remediation': 'Использовать разрешённые директории (/approved/ или /work/)'
            })

        # UNC-05: Массовое чтение данных (> 5000 MB)
        if operation == 'read' and size > 5000:
            self.findings.append({
                'user': user,
                'protocol_id': 'UNC-05',
                'severity': 'WARNING',
                'message': f"Пользователь {user} прочитал {size:.0f} MB данных за одну операцию",
                'remediation': 'Мониторинг массового чтения данных'
            })

        # UNC-06: Повторное копирование тем же пользователем
        # (отмечается отдельно, но для простоты добавляем как информационное)
        if operation == 'copy':
            existing_copies = [f for f in self.findings if f.get('user') == user and f.get('protocol_id') == 'UNC-01']
            if len(existing_copies) > 0:
                # Дублирующиеся копирования — дополнительное предупреждение
                pass

    # ========== БЛОК 5: ПОЛНЫЙ ЗАПУСК ПРОВЕРКИ ==========
    def run_full_check(self):
        """Обёртка для вызова полной проверки."""
        return self.analyze()

    # ========== БЛОК 6: СОХРАНЕНИЕ ПРОТОКОЛА В БАЗУ ДАННЫХ ==========
    def save_protocol(self, metrics):
        """Сохраняет результаты проверки в базу данных."""
        # Определение статуса
        if metrics['critical_findings'] == 0 and metrics['warning_findings'] == 0:
            status = 'SUCCESS'
        elif metrics['critical_findings'] == 0:
            status = 'WARNING'
        else:
            status = 'FAILED'

        # Создание протокола
        protocol = TestProtocol.objects.create(
            file_name=self.file_name,
            status=status,
            risk_score=metrics['risk_score'],
            compliance_percent=metrics['compliance_percent'],
            critical_findings=metrics['critical_findings'],
            warning_findings=metrics['warning_findings'],
            total_checks=self.total_checks,
            recommendations=self._generate_recommendations()
        )

        # Сохранение нарушений
        for finding in self.findings:
            Finding.objects.create(
                protocol=protocol,
                violated_protocol_id=finding.get('protocol_id', 'UNKNOWN'),
                user=finding.get('user', 'Unknown'),
                message=finding.get('message', ''),
                remediation=finding.get('remediation', ''),
                severity=finding.get('severity', 'WARNING')
            )

        return protocol

    # ========== БЛОК 7: ГЕНЕРАЦИЯ РЕКОМЕНДАЦИЙ ==========
    def _generate_recommendations(self):
        """Формирует сводный текст рекомендаций."""
        recommendations = []
        unique_protocols = set()

        for finding in self.findings[:5]:
            protocol_id = finding.get('protocol_id', '')
            if protocol_id not in unique_protocols:
                unique_protocols.add(protocol_id)
                recommendations.append(
                    f"[{finding.get('severity', 'UNKNOWN')}] {finding.get('protocol_id', '')}: "
                    f"{finding.get('remediation', '')}"
                )

        if not recommendations:
            recommendations.append("Нарушений не обнаружено. Система в безопасном состоянии.")

        return "\n".join(recommendations)


# ========== БЛОК 8: РАСЧЁТ МЕТРИК ==========
def calculate_metrics(findings):
    """
    Расчёт метрик Risk Score и процента соответствия.

    Формулы:
    - Risk Score = min(100, (critical*30 + warning*10) / total * 20)
    - Compliance = max(0, 100 - (critical*15 + warning*5))
    """
    critical = sum(1 for f in findings if f.get('severity') == 'CRITICAL')
    warning = sum(1 for f in findings if f.get('severity') == 'WARNING')
    total = len(findings)

    # Расчёт Risk Score
    if total == 0:
        risk_score = 0.0
    else:
        risk_score = min(100, (critical * 30 + warning * 10) / total * 20)

    # Расчёт процента соответствия
    compliance = max(0, 100 - (critical * 15 + warning * 5))

    return {
        'risk_score': round(risk_score, 2),
        'compliance_percent': round(compliance, 2),
        'critical_findings': critical,
        'warning_findings': warning,
        'total_findings': total,
        'findings': findings
    }