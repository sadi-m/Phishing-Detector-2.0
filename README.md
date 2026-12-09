# Phishing Detector 2.0

Веб-приложение на Flask для проверки ссылок на признаки фишинга. После входа можно отправить URL на проверку, увидеть оценку риска и список обнаруженных признаков. Результаты сохраняются в SQLite.

[Быстрый старт](#быстрый-старт) · [Возможности](#возможности) · [Структура](#структура) · [Развёртывание](docs/DEPLOY.md) · [Безопасность](SECURITY.md)

<p align="center">
  <img src="https://github.com/user-attachments/assets/b48849fe-d806-489c-be47-ba982733072b" width="800" alt="Интерфейс веб-приложения Phishing Detector 2.0">
</p>

## Быстрый старт

Для примера используется Python 3.14. Запускайте команды из корня репозитория.

**Windows, PowerShell**

```powershell
git clone https://github.com/sadi-m/Phishing-Detector-2.0.git
cd Phishing-Detector-2.0
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m flask --app app run --port 8080
```

**Linux и macOS**

```bash
git clone https://github.com/sadi-m/Phishing-Detector-2.0.git
cd Phishing-Detector-2.0
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m flask --app app run --port 8080
```

Откройте [127.0.0.1:8080](http://127.0.0.1:8080), зарегистрируйтесь и войдите. Для первой проверки можно использовать `https://example.com`. При первом запуске приложение создаёт SQLite-базу и локальный ключ сессии.

Прямой запуск `python app.py` также доступен. Он слушает на всех сетевых интерфейсах и использует переменную `PORT` (по умолчанию 8080). Для интерактивного анализа в терминале используйте `python main.py` внутри окружения проекта.

## Возможности

- **Анализ URL.** Эвристики учитывают структуру адреса, похожие домены, сокращатели ссылок и, при доступности WHOIS, возраст домена. Оценка показывает обнаруженные признаки и может пропустить фишинг.
- **Объяснение результата.** Ollama может сформировать краткое пояснение. При недоступности сервиса приложение выводит пояснение по правилам. Чтобы включить модель, запустите Ollama и загрузите `deepseek-r1` или укажите установленную модель через `OLLAMA_MODEL`.
- **Профиль и отзывы.** В профиле отображается число выполненных проверок. Пользователи могут оставлять оценки и отзывы.
- **Администрирование.** Панель позволяет управлять пользователями и отзывами и выгружать пользователей и проверки в XLSX. Порядок создания администратора описан в [SECURITY.md](SECURITY.md).

## Структура

| Путь | Назначение |
| --- | --- |
| [app.py](app.py), [templates/](templates/) | Flask-приложение и шаблоны страниц |
| [analyzer.py](analyzer.py), [ai_assistant.py](ai_assistant.py) | Правила оценки URL и пояснение результата |
| [database.py](database.py), [security.py](security.py) | SQLite, ограничение запросов и CSRF-защита |
| [main.py](main.py), [reset_admin.py](reset_admin.py) | Консольный анализатор и локальная утилита администратора |
| [tests/](tests/), [Flask CI](.github/workflows/flask.yml) | Проверки основных сценариев в GitHub Actions |
| [docs/](docs/), [render.yaml](render.yaml) | Инструкция и конфигурация развёртывания |

Переменные окружения перечислены в [.env.example](.env.example). Задавайте их в оболочке или настройках хостинга. Для локальной проверки после установки зависимостей используйте `python -m unittest discover -s tests -v`.

Проект распространяется по лицензии [Apache 2.0](LICENSE).
