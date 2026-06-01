"""
Django settings for django_project project.
Автор: Степанов А.И.
"""

import os
from pathlib import Path

# ========== БЛОК 1: БАЗОВЫЕ НАСТРОЙКИ ==========
# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = 'django-insecure-kbo-secret-key-2026-stepanov-logs-checker'

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

# Разрешённые хосты
ALLOWED_HOSTS = ['*']


# ========== БЛОК 2: УСТАНОВЛЕННЫЕ ПРИЛОЖЕНИЯ ==========
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'logs_checker',  # приложение для проверки логов
]


# ========== БЛОК 3: ПРОМЕЖУТОЧНОЕ ПРОГРАММНОЕ ОБЕСПЕЧЕНИЕ ==========
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

# Корневой URL конфигурации
ROOT_URLCONF = 'django_project.urls'


# ========== БЛОК 4: НАСТРОЙКИ ШАБЛОНОВ ==========
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

# WSGI приложение
WSGI_APPLICATION = 'django_project.wsgi.application'


# ========== БЛОК 5: НАСТРОЙКИ БАЗЫ ДАННЫХ ==========
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}


# ========== БЛОК 6: ПРОВЕРКА ПАРОЛЕЙ ==========
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


# ========== БЛОК 7: ИНТЕРНАЦИОНАЛИЗАЦИЯ ==========
LANGUAGE_CODE = 'ru-ru'
TIME_ZONE = 'Europe/Moscow'
USE_I18N = True
USE_TZ = True


# ========== БЛОК 8: СТАТИЧЕСКИЕ ФАЙЛЫ ==========
STATIC_URL = 'static/'
STATIC_ROOT = os.path.join(BASE_DIR, 'staticfiles')


# ========== БЛОК 9: МЕДИА ФАЙЛЫ (ДЛЯ ЗАГРУЗКИ CSV) ==========
MEDIA_URL = '/media/'
MEDIA_ROOT = os.path.join(BASE_DIR, 'media')


# ========== БЛОК 10: ТИП ПЕРВИЧНОГО КЛЮЧА ПО УМОЛЧАНИЮ ==========
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# ========== БЛОК 11: НАСТРОЙКИ БЕЗОПАСНОСТИ (ДЛЯ РАБОТЫ В REPLIT) ==========
# Отключаем проверку HTTPS для Replit (при необходимости)
SECURE_SSL_REDIRECT = False
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
SECURE_HSTS_SECONDS = 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_HSTS_PRELOAD = False

# Настройка прокси для корректной работы схемы
USE_X_FORWARDED_HOST = True
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')