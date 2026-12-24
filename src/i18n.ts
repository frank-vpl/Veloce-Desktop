/*
 * Internationalization: language registry and UI string lookup.
 *
 * English strings are the keys; translate() resolves them through the
 * bundled locale tables (with the Persian overrides below) and falls
 * back to the English text itself when a translation is missing.
 */
import locales from "./locales.json";
export const languages: Record<string, string> = {
  en: "English",
  fa: "فارسی",
  ar: "العربية",
  de: "Deutsch",
  ru: "Русский",
  zh: "中文",
  tr: "Türkçe",
};
const extra: Record<string, string[]> = {
  Overview: [
    "نمای کلی",
    "نظرة عامة",
    "Übersicht",
    "Обзор",
    "概览",
    "Genel bakış",
  ],
  Profiles: [
    "پروفایل‌ها",
    "الملفات",
    "Profile",
    "Профили",
    "配置",
    "Profiller",
  ],
  Activity: ["فعالیت‌ها", "النشاط", "Aktivität", "Журнал", "活动", "Etkinlik"],
  Download: ["دانلود", "تنزيل", "Download", "Загрузка", "下载", "İndirme"],
  Upload: ["آپلود", "رفع", "Upload", "Отдача", "上传", "Yükleme"],
  Latency: ["تأخیر", "زمن الاستجابة", "Latenz", "Задержка", "延迟", "Gecikme"],
  Favorites: [
    "علاقه‌مندی‌ها",
    "المفضلة",
    "Favoriten",
    "Избранное",
    "收藏",
    "Favoriler",
  ],
  "System Proxy": [
    "پروکسی سیستم",
    "وكيل النظام",
    "Systemproxy",
    "Системный прокси",
    "系统代理",
    "Sistem proxy",
  ],
  "TUN Mode": [
    "حالت TUN",
    "وضع TUN",
    "TUN-Modus",
    "Режим TUN",
    "TUN 模式",
    "TUN modu",
  ],
  "Add profile": [
    "افزودن پروفایل",
    "إضافة ملف",
    "Profil hinzufügen",
    "Добавить",
    "添加配置",
    "Profil ekle",
  ],
  "Test all": [
    "تست همه",
    "اختبار الكل",
    "Alle testen",
    "Тест всех",
    "全部测试",
    "Tümünü test et",
  ],
  "Auto-connect": [
    "اتصال خودکار",
    "اتصال تلقائي",
    "Auto-Verbindung",
    "Автоподключение",
    "自动连接",
    "Otomatik bağlan",
  ],
  "Launch at login": [
    "اجرا هنگام ورود",
    "عند تسجيل الدخول",
    "Autostart",
    "Автозапуск",
    "登录时启动",
    "Oturum açınca başlat",
  ],
  "Quick access": [
    "دسترسی سریع",
    "وصول سريع",
    "Schnellzugriff",
    "Быстрый доступ",
    "快捷访问",
    "Hızlı erişim",
  ],
  "View all": ["نمایش همه", "عرض الكل", "Alle anzeigen", "Все", "全部", "Tümü"],
  "Session time": [
    "مدت اتصال",
    "مدة الاتصال",
    "Sitzungszeit",
    "Время сеанса",
    "会话时间",
    "Süre",
  ],
  General: ["عمومی", "عام", "Allgemein", "Общие", "通用", "Genel"],
  Network: ["شبکه", "الشبكة", "Netzwerk", "Сеть", "网络", "Ağ"],
  Security: [
    "امنیت",
    "الأمان",
    "Sicherheit",
    "Безопасность",
    "安全",
    "Güvenlik",
  ],
  About: ["درباره", "حول", "Info", "О программе", "关于", "Hakkında"],
  "No activity yet": [
    "هنوز فعالیتی ثبت نشده",
    "لا يوجد نشاط",
    "Keine Aktivität",
    "Нет записей",
    "暂无活动",
    "Henüz etkinlik yok",
  ],
  Preview: ["پیش‌نمایش", "معاينة", "Vorschau", "Демо", "预览", "Önizleme"],
  Unlock: ["باز کردن قفل", "فتح", "Entsperren", "Открыть", "解锁", "Kilidi aç"],
  Theme: ["پوسته", "المظهر", "Design", "Тема", "主题", "Tema"],
  Dark: ["تیره", "داكن", "Dunkel", "Тёмная", "深色", "Koyu"],
  Light: ["روشن", "فاتح", "Hell", "Светлая", "浅色", "Açık"],
};
const fa: Record<string, string> = {
  Connected: "متصل",
  Disconnected: "قطع اتصال",
  Connecting: "در حال اتصال",
  Routing: "مسیریابی",
  Name: "نام",
  "Open servers": "فهرست سرورها",
  Local: "محلی",
  Password: "رمز عبور",
  Server: "سرور",
  "LAN sharing": "اشتراک در شبکهٔ محلی",
  Connection: "اتصال",
  "Mixed port": "پورت پروکسی محلی",
  "Process names, separated by commas":
    "نام فایل اجرایی برنامه‌ها با کامای انگلیسی",
  "Applies in TUN mode.": "تنها در حالت TUN اعمال می‌شود.",
  "Settings apply on reconnect.":
    "تغییرات شبکه پس از اتصال مجدد اعمال می‌شوند.",
  "Check for updates": "بررسی به‌روزرسانی",
  "Vault password": "رمز گاوصندوق",
  "Set password": "تعیین رمز",
  "Remove password": "حذف رمز",
  "At least 8 characters": "حداقل ۸ نویسه",
  "Keep proxy on core failure": "حفظ پروکسی هنگام توقف هسته",
  "Only affects apps that use the system proxy.":
    "فقط برنامه‌هایی که از پروکسی سیستم استفاده می‌کنند تحت تأثیر قرار می‌گیرند.",
  "Local encryption uses a key stored beside your profiles. Set a password for separate protection.":
    "کلید محلی کنار پروفایل‌ها ذخیره می‌شود. برای حفاظت مستقل، رمز بگذارید.",
  "Password protection enabled": "رمزگذاری با گذرواژه فعال است",
  "Profile added": "پروفایل اضافه شد",
  Updated: "به‌روز شد",
  "All profiles": "همهٔ پروفایل‌ها",
  "QR image": "تصویر QR",
  Share: "اشتراک‌گذاری",
  Edit: "ویرایش",
  "Copy JSON": "کپی JSON",
  "This contains private credentials.":
    "این اطلاعات شامل مشخصات محرمانهٔ اتصال است.",
  "Use desktop build to connect.": "برای اتصال از نسخهٔ دسکتاپ استفاده کنید.",
  "Select a server": "انتخاب سرور",
  "No results": "نتیجه‌ای یافت نشد",
  Refresh: "به‌روزرسانی",
  "Session ended": "نشست پایان یافت",
  "Test complete": "پایان آزمون",
  "Core stopped": "هسته متوقف شد",
  "Release proxy": "آزاد کردن پروکسی",
  "HTTP is not encrypted.": "HTTP رمزگذاری نشده است.",
  "Download the desktop build for live network actions.":
    "برای اتصال واقعی نسخهٔ دسکتاپ را اجرا کنید.",
  "Event log": "گزارش رویدادها",
  "No update available": "به‌روز هستید",
  Active: "فعال",
  Duration: "مدت اتصال",
  Color: "رنگ",
  "Health check": "آزمون اتصال",
  "Test URL": "آدرس آزمون",
  "Timeout (s)": "مهلت (ثانیه)",
  "Smart routing": "مسیریابی هوشمند",
  None: "هیچ‌کدام",
  "Sort by delay": "مرتب‌سازی با تأخیر",
  "Connection mode": "نوع اتصال",
  "Try a different search": "عبارت دیگری جست‌وجو کنید",
  "VPN requires administrator permission.":
    "برای اتصال VPN اجازهٔ مدیر سیستم لازم است.",
  "Direct routes use your own IP.":
    "مسیرهای مستقیم از IP اصلی شما استفاده می‌کنند.",
  "Country suffix only": "فقط پسوند دامنهٔ کشور",
  "Connected via": "متصل از طریق",
  "No server selected": "سروری انتخاب نشده",
  "Please disconnect first": "ابتدا اتصال را قطع کنید",
  "Unlock profiles": "قفل پروفایل‌ها را باز کنید",
  "Profile name": "نام پروفایل",
  "Server address": "آدرس سرور",
  "Cancel test": "لغو آزمون",
  "System proxy held until released":
    "پروکسی سیستم تا زمان آزادسازی حفظ می‌شود",
  Accent: "رنگ اصلی",
  Status: "وضعیت",
  Interface: "رابط کاربری",
  "Test failed": "آزمون ناموفق بود",
  "Test in progress": "در حال آزمون",
  "Server list": "فهرست سرورها",
  "Core available": "هسته آماده است",
  "Missing core": "هسته پیدا نشد",
  Copied: "کپی شد",
  "Update available": "نسخهٔ جدید موجود است",
};
/** Build the string lookup for a language, falling back to English. */
export function translate(lang: string) {
  const dict: Record<string, string> = (locales as any)[lang] || {};
  return (s: string) =>
    (lang === "fa" && fa[s]) ||
    extra[s]?.[Object.keys(languages).indexOf(lang) - 1] ||
    dict[s] ||
    s;
}
export type T = ReturnType<typeof translate>;
