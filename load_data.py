"""
Скрипт инициализации базы данных тестовыми протоколами
Автор: Степанов А.И.
"""

import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'django_project.settings')
django.setup()

from logs_checker.models import SecurityProtocol

# Создание протоколов безопасности
protocols = [
    {
        'protocol_id': 'UNC-01',
        'name': 'Массовое копирование данных',
        'description': 'Выявление операций копирования объёмом более 1000 MB за одну операцию',
        'rule_pattern': 'operation=copy AND size_mb>1000',
        'severity': 'CRITICAL',
        'remediation': 'Настроить лимиты на объём копирования. Рекомендуется разбивать большие объёмы на части.'
    },
    {
        'protocol_id': 'UNC-02',
        'name': 'Копирование из защищённой зоны',
        'description': 'Выявление копирования данных из директорий, содержащих конфиденциальную информацию',
        'rule_pattern': 'operation=copy AND source contains "/confidential/" OR "/secret/"',
        'severity': 'CRITICAL',
        'remediation': 'Проверить права доступа пользователя. При отсутствии необходимости — заблокировать доступ.'
    },
    {
        'protocol_id': 'UNC-03',
        'name': 'Копирование в нерабочее время',
        'description': 'Выявление операций копирования в период с 23:00 до 06:00',
        'rule_pattern': 'operation=copy AND hour BETWEEN 23 AND 6',
        'severity': 'WARNING',
        'remediation': 'Настроить расписание массовых операций копирования на рабочее время.'
    },
    {
        'protocol_id': 'UNC-04',
        'name': 'Копирование в неавторизованное место',
        'description': 'Выявление копирования в директории, не входящие в список разрешённых',
        'rule_pattern': 'operation=copy AND destination NOT contains "/approved/"',
        'severity': 'WARNING',
        'remediation': 'Использовать разрешённые директории (/approved/ или /work/) для копирования.'
    },
    {
        'protocol_id': 'UNC-05',
        'name': 'Массовое чтение данных',
        'description': 'Выявление операций чтения объёмом более 5000 MB',
        'rule_pattern': 'operation=read AND size_mb>5000',
        'severity': 'WARNING',
        'remediation': 'Настроить мониторинг массового чтения данных. Проверить необходимость такого объёма.'
    },
]

for p in protocols:
    obj, created = SecurityProtocol.objects.get_or_create(
        protocol_id=p['protocol_id'],
        defaults={
            'name': p['name'],
            'description': p['description'],
            'rule_pattern': p['rule_pattern'],
            'severity': p['severity'],
            'remediation': p['remediation']
        }
    )
    if created:
        print(f"Создан протокол: {p['protocol_id']} - {p['name']}")
    else:
        print(f"Протокол уже существует: {p['protocol_id']}")

print("\nИнициализация завершена!")