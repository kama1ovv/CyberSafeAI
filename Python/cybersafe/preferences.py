THEMES = {"system": "Системная", "light": "Светлая", "dark": "Тёмная"}
TEXT_SIZES = {"normal": "Обычный", "large": "Крупный", "extra": "Очень крупный"}
DENSITIES = {"normal": "Обычный", "compact": "Компактный"}
START_PAGES = {"home": "Обзор", "check": "Новая проверка", "history": "История", "learning": "План защиты",
               "analytics": "Аналитика", "archive": "Архив", "notifications": "Уведомления"}
STAFF_PAGES = {"dashboard": "Сводка администратора", "tickets": "Обращения", "reports": "Жалобы"}
ARCHIVE_LEVELS = {"off": "Только вручную", "high": "Высокий риск", "medium": "Средний и высокий риск"}
ACCOUNT_SECTIONS = {
    "profile": ("Данные аккаунта", "person"),
    "security": ("Безопасность", "shield"),
    "appearance": ("Внешний вид", "palette"),
    "application": ("Приложение", "settings"),
    "notifications": ("Уведомления", "bell"),
    "scanner": ("Проверки", "scan"),
    "integrations": ("ИИ и интеграции", "spark"),
}



def start_pages(role):
    return {**START_PAGES, **STAFF_PAGES} if role in ("admin", "superadmin") else START_PAGES
