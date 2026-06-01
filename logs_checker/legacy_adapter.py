# Модуль-прокладка для обеспечения обратной совместимости

from django.http import HttpResponse

def legacy_check(request):
    """Заглушка для устаревшего формата запросов."""
    return HttpResponse("Legacy endpoint not supported.", status=410)
