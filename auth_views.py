"""
Представления для аутентификации пользователей
Автор: Степанов А.И.
"""

# ========== БЛОК 1: ИМПОРТ БИБЛИОТЕК ==========
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.forms import AuthenticationForm


# ========== БЛОК 2: ПРЕДСТАВЛЕНИЕ ВХОДА ==========
def login_view(request):
    """Обработка входа пользователя."""
    if request.method == 'POST':
        form = AuthenticationForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            next_url = request.GET.get('next', '/')
            return redirect(next_url)
    else:
        form = AuthenticationForm()

    return render(request, 'logs_checker/login.html', {'form': form})


# ========== БЛОК 3: ПРЕДСТАВЛЕНИЕ ВЫХОДА ==========
def logout_view(request):
    """Выход пользователя из системы."""
    logout(request)
    return render(request, 'logs_checker/logged_out.html')