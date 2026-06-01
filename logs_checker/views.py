"""
Представления (views) приложения logs_checker
Автор: Степанов А.И.
"""

# ========== БЛОК 1: ИМПОРТ БИБЛИОТЕК ==========
import os
import csv
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.core.files.storage import FileSystemStorage
from django.conf import settings
from .security_logic import LogsSecurityChecker, calculate_metrics
from .models import SecurityProtocol, TestProtocol, Finding


# ========== БЛОК 2: ГЛАВНАЯ СТРАНИЦА (ТОЛЬКО ДЛЯ АВТОРИЗОВАННЫХ) ==========
@login_required
def index(request):
    """Главная страница с формой загрузки логов и результатами."""
    protocols = SecurityProtocol.objects.filter(is_active=True)

    context = {
        'title': 'Контейнер безопасности хранилища больших данных - Вариант №1',
        'author': 'Степанов А.И.',
        'protocols': protocols,
    }

    # ========== БЛОК 3: ОБРАБОТКА POST-ЗАПРОСА (ЗАГРУЗКА ФАЙЛА) ==========
    if request.method == 'POST' and request.FILES.get('log_file'):
        uploaded_file = request.FILES['log_file']

        # Проверка расширения файла
        if not uploaded_file.name.endswith('.csv'):
            context['error'] = 'Пожалуйста, загрузите файл в формате CSV'
            return render(request, 'logs_checker/index.html', context)

        # Сохранение файла
        fs = FileSystemStorage(location=os.path.join(settings.MEDIA_ROOT, 'uploads'))
        filename = fs.save(uploaded_file.name, uploaded_file)
        file_path = fs.path(filename)

        # ========== БЛОК 4: ЗАПУСК ПРОВЕРКИ ==========
        checker = LogsSecurityChecker(file_path, uploaded_file.name)
        findings = checker.run_full_check()
        metrics = calculate_metrics(findings)

        # ========== БЛОК 5: СОХРАНЕНИЕ РЕЗУЛЬТАТОВ ==========
        protocol = checker.save_protocol(metrics)

        # ========== БЛОК 6: ФОРМИРОВАНИЕ HTML ДЛЯ ВЫВОДА ==========
        findings_html = ""
        for finding in metrics.get('findings', []):
            severity_class = "critical" if finding.get('severity') == 'CRITICAL' else "warning" if finding.get('severity') == 'WARNING' else "info"
            findings_html += f"""
            <li class='{severity_class}'>
                <strong>[{finding.get('protocol_id')}] [{finding.get('severity')}]</strong> 
                Пользователь: {finding.get('user')}<br>
                {finding.get('message')}<br>
                <small>Рекомендация: {finding.get('remediation')}</small>
            </li>
            """

        # Дополнение контекста результатами
        context.update({
            'metrics': metrics,
            'findings_html': findings_html,
            'protocol_number': protocol.protocol_number,
            'has_results': True,
            'uploaded_file_name': uploaded_file.name,
        })

        # Удаление временного файла
        os.remove(file_path)

        return render(request, 'logs_checker/index.html', context)

    context['has_results'] = False
    return render(request, 'logs_checker/index.html', context)


# ========== БЛОК 7: ИСТОРИЯ ПРОВЕРОК ==========
@login_required
def history(request):
    """Страница с историей проверок."""
    protocols = TestProtocol.objects.all().order_by('-test_date')[:20]
    return render(request, 'logs_checker/history.html', {'protocols': protocols})


# ========== БЛОК 8: ДЕТАЛЬНЫЙ ПРОСМОТР ПРОТОКОЛА ==========
@login_required
def protocol_detail(request, protocol_id):
    """Детальный просмотр протокола проверки."""
    protocol = TestProtocol.objects.get(protocol_number=protocol_id)
    findings = Finding.objects.filter(protocol=protocol)
    return render(request, 'logs_checker/protocol_detail.html', {
        'protocol': protocol,
        'findings': findings
    })