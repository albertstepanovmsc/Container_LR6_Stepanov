"""
Маршруты приложения logs_checker
Автор: Степанов А.И.
"""

# ========== БЛОК 1: ИМПОРТ БИБЛИОТЕК ==========
from django.urls import path
from . import views
from . import auth_views

# ========== БЛОК 2: ПРОСТРАНСТВО ИМЁН ==========
app_name = 'logs_checker'

# ========== БЛОК 3: МАРШРУТИЗАЦИЯ ==========
urlpatterns = [
    path('', views.index, name='index'),                     # главная страница
    path('login/', auth_views.login_view, name='login'),     # страница входа
    path('logout/', auth_views.logout_view, name='logout'),  # выход
    path('history/', views.history, name='history'),         # история проверок
    path('protocol/<str:protocol_id>/', views.protocol_detail, name='protocol_detail'),
]