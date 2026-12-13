/**
 * AML Sentinel — Enterprise Internationalization (i18n) & Localization (l10n) Engine
 * ==================================================================================
 * Zero-dependency client i18n/l10n layer (`window.SentinelI18n`) across all workspace views:
 *  - 4 institutional locales: en-US (LTR), es-ES (LTR), fr-FR (LTR), ar-SA (RTL)
 *  - Parameterized translation lookup `t(key, params)` with automatic fallback to en-US
 *  - Automatic DOM hydration (`data-i18n`, `data-i18n-placeholder`, `data-i18n-title`, `data-i18n-aria-label`)
 *  - Dynamic `<html lang="..." dir="ltr|rtl">` updates + cross-tab synchronization
 *  - Full `Intl` formatters: currency, number, percent, date, dateTime (local or UTC), relativeTime
 */
(function (global) {
    'use strict';

    if (global.SentinelI18n) return;

    const STORAGE_LOCALE_KEY = 'sentinel_locale';
    const STORAGE_TZ_KEY = 'sentinel_tz';
    const DEFAULT_LOCALE = 'en-US';

    const SUPPORTED_LOCALES = [
        { code: 'en-US', shortLabel: 'EN', label: 'English (US)', dir: 'ltr', defaultCurrency: 'USD' },
        { code: 'es-ES', shortLabel: 'ES', label: 'Español (ES)', dir: 'ltr', defaultCurrency: 'EUR' },
        { code: 'fr-FR', shortLabel: 'FR', label: 'Français (FR)', dir: 'ltr', defaultCurrency: 'EUR' },
        { code: 'ar-SA', shortLabel: 'AR', label: 'العربية (RTL)', dir: 'rtl', defaultCurrency: 'SAR' },
    ];

    const CATALOGS = {
        'en-US': {
            'nav.home_aria': 'Sentinel Home',
            'nav.overview': 'Overview',
            'nav.triage': 'Triage',
            'nav.investigations': 'Investigations',
            'nav.network': 'Network',
            'nav.modules': 'Modules',
            'nav.search': 'Search',
            'nav.notifications': 'Notifications',
            'nav.profile': 'Account Profile',
            'nav.sign_out': 'Sign Out',
            'nav.group_investigations': 'Investigations & Reporting',
            'nav.group_governance': 'Governance & Admin',
            'nav.customers': 'Customer 360 Dossier',
            'nav.sar_editor': 'SAR / STR Draft Editor',
            'nav.sar_queue': 'SAR Filing Queue',
            'nav.compliance_ops': 'Compliance Ops Hub',
            'nav.rules': 'Rule & Threshold Builder',
            'nav.ml_gov': 'AI & Model Governance',
            'nav.risk_appetite': 'Risk Appetite Settings',
            'nav.audit_vault': 'Immutable Audit Vault',
            'nav.users_rbac': 'Team & RBAC',
            'nav.system_health': 'System Health',
            'a11y.skip_to_main': 'Skip to main content',
            'a11y.shortcuts_btn': 'Keyboard shortcuts (?)',
            'a11y.theme_toggle': 'Switch color theme ({mode})',
            'a11y.locale_select': 'Select display language',
            'a11y.close': 'Close',
            'a11y.dismiss': 'Dismiss notification',
            'a11y.loading': 'Loading workspace data…',
            'theme.light': 'Light',
            'theme.dark': 'Dark',
            'theme.system': 'System',
            'theme.switched': 'Theme set to {mode}.',
            'locale.switched': 'Language switched to {label}.',
            'cmdk.placeholder': 'Search accounts, cases, alerts, SARs, or jump to module…',
            'cmdk.empty': 'No matching accounts, cases, alerts, or views.',
            'cmdk.footer_hint': '↑↓ Navigate · ↵ Open · ESC Close',
            'cmdk.theme_switch': 'Toggle Color Theme (Light / Dark / System)',
            'cmdk.shortcuts_open': 'Open Keyboard Shortcuts Reference (?)',
            'notif.heading': 'Notifications & SLA Escalations',
            'notif.check_sla': 'Check SLAs',
            'notif.mark_all_read': 'Mark all read',
            'notif.empty': 'All clear — no SLA escalations or notifications.',
            'net.offline_banner': 'You are offline — showing last loaded compliance view.',
            'net.offline_queued': 'You are offline — {count} pending action(s) will sync automatically when reconnected.',
            'net.online_restored': 'Connection restored. Refreshing live compliance state.',
            'net.retrying': 'Temporary service delay ({reason}). Retrying attempt {attempt} of {max} in {seconds}s…',
            'net.retry_recovered': 'Service connection recovered.',
            'net.retry_now': 'Retry',
            'net.replay_queue': 'Sync Now',
            'net.ws_reconnecting': 'Live telemetry reconnecting…',
            'net.ws_reconnect': 'Reconnect',
            'opt.saving': 'Saving change…',
            'opt.saved': 'Changes saved.',
            'opt.rolled_back': 'Could not save change — previous state restored.',
            'err.offline': 'You appear to be offline. Check your network connection and try again.',
            'err.timeout': 'The request took too long to respond. Please try again in a moment.',
            'err.cancelled': 'Request cancelled.',
            'err.400': 'Please check your input and try again.',
            'err.401': 'Your session has expired. Please sign in again to continue.',
            'err.403': 'You do not have permission to perform this action.',
            'err.404': 'The requested record could not be found. It may have been archived or moved.',
            'err.408': 'The server timed out waiting for the request. Please try again.',
            'err.409': 'This action conflicts with an in-progress update. Refresh and try again.',
            'err.412': 'Another analyst updated this record while you were editing. Refresh to view the latest version before saving.',
            'err.413': 'The uploaded file or payload exceeds the maximum allowed size.',
            'err.415': 'This file type or content format is not supported.',
            'err.422': 'Some fields need attention before this request can be submitted.',
            'err.423': 'This record is currently locked by another analyst.',
            'err.429': 'Too many requests in a short period. Please wait a few seconds and retry.',
            'err.429_wait': 'Rate limit reached. Please wait {seconds} seconds before retrying.',
            'err.5xx': 'Our compliance service is experiencing a temporary interruption. Your work has not been lost — please try again shortly.',
            'err.generic': 'Something went wrong while completing your request. Please try again.',
            'err.support_ref': 'Ref: {ref}',
            'err.try_again': 'Retry',
            'err.refresh_page': 'Refresh Page',
            'kbd.title': 'Keyboard Shortcuts',
            'kbd.subtitle': 'Navigate AML Sentinel rapidly without leaving the keyboard.',
            'kbd.cat_global': 'Global Controls',
            'kbd.cat_nav': 'Go To Workspace (Press G then key)',
            'kbd.open_cmdk': 'Open Global Command Palette',
            'kbd.open_help': 'Show Keyboard Shortcuts',
            'kbd.toggle_theme': 'Cycle Light / Dark / System Theme',
            'kbd.close_dialog': 'Close active modal, menu, or popover',
            'kbd.go_overview': 'Go to Executive Overview',
            'kbd.go_triage': 'Go to Alert Triage Queue',
            'kbd.go_investigations': 'Go to Investigations Cockpit',
            'kbd.go_network': 'Go to Network Graph Explorer',
            'kbd.go_customers': 'Go to Customer 360 Dossier',
            'kbd.go_sar_queue': 'Go to SAR Filing Queue',
            'kbd.go_audit': 'Go to Immutable Audit Vault',
            'kbd.go_health': 'Go to System Health',
        },
        'es-ES': {
            'nav.home_aria': 'Inicio de Sentinel',
            'nav.overview': 'Resumen',
            'nav.triage': 'Triaje',
            'nav.investigations': 'Investigaciones',
            'nav.network': 'Red',
            'nav.modules': 'Módulos',
            'nav.search': 'Buscar',
            'nav.notifications': 'Notificaciones',
            'nav.profile': 'Perfil de cuenta',
            'nav.sign_out': 'Cerrar sesión',
            'nav.group_investigations': 'Investigaciones e Informes',
            'nav.group_governance': 'Gobernanza y Administración',
            'nav.customers': 'Expediente Cliente 360',
            'nav.sar_editor': 'Editor de Borradores SAR / STR',
            'nav.sar_queue': 'Cola de Presentación SAR',
            'nav.compliance_ops': 'Centro de Operaciones AML',
            'nav.rules': 'Constructor de Reglas',
            'nav.ml_gov': 'Gobernanza de IA y Modelos',
            'nav.risk_appetite': 'Apetito de Riesgo',
            'nav.audit_vault': 'Bóveda de Auditoría Inmutable',
            'nav.users_rbac': 'Equipo y RBAC',
            'nav.system_health': 'Estado del Sistema',
            'a11y.skip_to_main': 'Saltar al contenido principal',
            'a11y.shortcuts_btn': 'Atajos de teclado (?)',
            'a11y.theme_toggle': 'Cambiar tema de color ({mode})',
            'a11y.locale_select': 'Seleccionar idioma',
            'a11y.close': 'Cerrar',
            'a11y.dismiss': 'Descartar aviso',
            'a11y.loading': 'Cargando datos del espacio de trabajo…',
            'theme.light': 'Claro',
            'theme.dark': 'Oscuro',
            'theme.system': 'Sistema',
            'theme.switched': 'Tema cambiado a {mode}.',
            'locale.switched': 'Idioma cambiado a {label}.',
            'cmdk.placeholder': 'Buscar cuentas, casos, alertas, SARs o ir a un módulo…',
            'cmdk.empty': 'No se encontraron cuentas, casos, alertas ni vistas.',
            'cmdk.footer_hint': '↑↓ Navegar · ↵ Abrir · ESC Cerrar',
            'cmdk.theme_switch': 'Cambiar tema (Claro / Oscuro / Sistema)',
            'cmdk.shortcuts_open': 'Abrir guía de atajos de teclado (?)',
            'notif.heading': 'Notificaciones y Escalaciones SLA',
            'notif.check_sla': 'Revisar SLAs',
            'notif.mark_all_read': 'Marcar todo leído',
            'notif.empty': 'Todo al día — sin escalaciones ni notificaciones.',
            'net.offline_banner': 'Sin conexión — mostrando la última vista cargada.',
            'net.offline_queued': 'Sin conexión — {count} acción(es) pendiente(s) se sincronizarán al reconectar.',
            'net.online_restored': 'Conexión restablecida. Actualizando estado de cumplimiento.',
            'net.retrying': 'Retraso temporal ({reason}). Reintento {attempt} de {max} en {seconds}s…',
            'net.retry_recovered': 'Conexión con el servicio recuperada.',
            'net.retry_now': 'Reintentar',
            'net.replay_queue': 'Sincronizar ahora',
            'net.ws_reconnecting': 'Reconectando telemetría en vivo…',
            'net.ws_reconnect': 'Reconectar',
            'opt.saving': 'Guardando cambio…',
            'opt.saved': 'Cambios guardados.',
            'opt.rolled_back': 'No se pudo guardar el cambio — se restauró el estado anterior.',
            'err.offline': 'Parece que no tienes conexión. Verifica tu red e inténtalo de nuevo.',
            'err.timeout': 'La solicitud tardó demasiado en responder. Inténtalo nuevamente en un momento.',
            'err.cancelled': 'Solicitud cancelada.',
            'err.400': 'Revisa los datos ingresados e inténtalo de nuevo.',
            'err.401': 'Tu sesión ha expirado. Inicia sesión nuevamente para continuar.',
            'err.403': 'No tienes permisos para realizar esta acción.',
            'err.404': 'No se encontró el registro solicitado. Puede haber sido archivado o movido.',
            'err.408': 'Se agotó el tiempo de espera del servidor. Inténtalo de nuevo.',
            'err.409': 'Esta acción entra en conflicto con una actualización en curso. Recarga e intenta de nuevo.',
            'err.412': 'Otro analista actualizó este registro mientras editabas. Actualiza para ver la última versión.',
            'err.413': 'El archivo o contenido supera el tamaño máximo permitido.',
            'err.415': 'Este tipo de archivo o formato no es compatible.',
            'err.422': 'Algunos campos requieren revisión antes de enviar la solicitud.',
            'err.423': 'Este registro está bloqueado actualmente por otro analista.',
            'err.429': 'Demasiadas solicitudes en poco tiempo. Espera unos segundos y vuelve a intentarlo.',
            'err.429_wait': 'Límite de solicitudes alcanzado. Espera {seconds} segundos antes de reintentar.',
            'err.5xx': 'El servicio sufre una interrupción temporal. Tu trabajo no se ha perdido — inténtalo en breve.',
            'err.generic': 'Ocurrió un error al completar la solicitud. Inténtalo de nuevo.',
            'err.support_ref': 'Ref: {ref}',
            'err.try_again': 'Reintentar',
            'err.refresh_page': 'Recargar página',
            'kbd.title': 'Atajos de teclado',
            'kbd.subtitle': 'Navega AML Sentinel rápidamente sin soltar el teclado.',
            'kbd.cat_global': 'Controles globales',
            'kbd.cat_nav': 'Ir al módulo (Pulsa G y luego la tecla)',
            'kbd.open_cmdk': 'Abrir paleta de comandos',
            'kbd.open_help': 'Mostrar atajos de teclado',
            'kbd.toggle_theme': 'Alternar tema Claro / Oscuro / Sistema',
            'kbd.close_dialog': 'Cerrar ventana, menú o diálogo activo',
            'kbd.go_overview': 'Ir al Resumen Ejecutivo',
            'kbd.go_triage': 'Ir a la Cola de Triaje',
            'kbd.go_investigations': 'Ir a Investigaciones',
            'kbd.go_network': 'Ir al Explorador de Red',
            'kbd.go_customers': 'Ir a Cliente 360',
            'kbd.go_sar_queue': 'Ir a Cola SAR',
            'kbd.go_audit': 'Ir a Bóveda de Auditoría',
            'kbd.go_health': 'Ir a Estado del Sistema',
        },
        'fr-FR': {
            'nav.home_aria': 'Accueil Sentinel',
            'nav.overview': 'Aperçu',
            'nav.triage': 'Triage',
            'nav.investigations': 'Enquêtes',
            'nav.network': 'Réseau',
            'nav.modules': 'Modules',
            'nav.search': 'Rechercher',
            'nav.notifications': 'Notifications',
            'nav.profile': 'Profil du compte',
            'nav.sign_out': 'Déconnexion',
            'nav.group_investigations': 'Enquêtes et Déclarations',
            'nav.group_governance': 'Gouvernance et Administration',
            'nav.customers': 'Dossier Client 360',
            'nav.sar_editor': 'Éditeur SAR / STR',
            'nav.sar_queue': 'File de dépôt SAR',
            'nav.compliance_ops': 'Centre Opérations AML',
            'nav.rules': 'Règles et Seuils',
            'nav.ml_gov': 'Gouvernance IA et Modèles',
            'nav.risk_appetite': 'Appétit au Risque',
            'nav.audit_vault': 'Coffre d’Audit Immuable',
            'nav.users_rbac': 'Équipe et RBAC',
            'nav.system_health': 'Santé du Système',
            'a11y.skip_to_main': 'Aller au contenu principal',
            'a11y.shortcuts_btn': 'Raccourcis clavier (?)',
            'a11y.theme_toggle': 'Changer le thème ({mode})',
            'a11y.locale_select': 'Choisir la langue',
            'a11y.close': 'Fermer',
            'a11y.dismiss': 'Ignorer la notification',
            'a11y.loading': 'Chargement des données…',
            'theme.light': 'Clair',
            'theme.dark': 'Sombre',
            'theme.system': 'Système',
            'theme.switched': 'Thème défini sur {mode}.',
            'locale.switched': 'Langue définie sur {label}.',
            'cmdk.placeholder': 'Rechercher comptes, dossiers, alertes, SAR ou modules…',
            'cmdk.empty': 'Aucun compte, dossier, alerte ou module correspondant.',
            'cmdk.footer_hint': '↑↓ Naviguer · ↵ Ouvrir · ESC Fermer',
            'cmdk.theme_switch': 'Changer le thème (Clair / Sombre / Système)',
            'cmdk.shortcuts_open': 'Afficher les raccourcis clavier (?)',
            'notif.heading': 'Notifications et Escalades SLA',
            'notif.check_sla': 'Vérifier les SLA',
            'notif.mark_all_read': 'Tout marquer lu',
            'notif.empty': 'Tout est à jour — aucune escalade ou notification.',
            'net.offline_banner': 'Vous êtes hors ligne — affichage de la dernière vue chargée.',
            'net.offline_queued': 'Hors ligne — {count} action(s) en attente seront synchronisées à la reconnexion.',
            'net.online_restored': 'Connexion rétablie. Actualisation en cours.',
            'net.retrying': 'Ralentissement temporaire ({reason}). Tentative {attempt} sur {max} dans {seconds}s…',
            'net.retry_recovered': 'Connexion au service rétablie.',
            'net.retry_now': 'Réessayer',
            'net.replay_queue': 'Synchroniser',
            'net.ws_reconnecting': 'Reconnexion du flux en direct…',
            'net.ws_reconnect': 'Reconnecter',
            'opt.saving': 'Enregistrement…',
            'opt.saved': 'Modifications enregistrées.',
            'opt.rolled_back': 'Échec de l’enregistrement — état précédent restauré.',
            'err.offline': 'Vous semblez être hors ligne. Vérifiez votre connexion et réessayez.',
            'err.timeout': 'La requête a expiré. Veuillez réessayer dans un instant.',
            'err.cancelled': 'Requête annulée.',
            'err.400': 'Veuillez vérifier votre saisie et réessayer.',
            'err.401': 'Votre session a expiré. Veuillez vous reconnecter.',
            'err.403': 'Vous n’avez pas l’autorisation d’effectuer cette action.',
            'err.404': 'L’enregistrement demandé est introuvable ou a été archivé.',
            'err.408': 'Le délai d’attente du serveur est dépassé. Veuillez réessayer.',
            'err.409': 'Cette action entre en conflit avec une mise à jour en cours. Actualisez et réessayez.',
            'err.412': 'Un autre analyste a modifié cet enregistrement. Actualisez pour charger la dernière version.',
            'err.413': 'Le fichier ou le contenu dépasse la taille maximale autorisée.',
            'err.415': 'Ce format de fichier n’est pas pris en charge.',
            'err.422': 'Certains champs doivent être corrigés avant l’envoi.',
            'err.423': 'Cet enregistrement est verrouillé par un autre analyste.',
            'err.429': 'Trop de requêtes en peu de temps. Patientez quelques secondes avant de réessayer.',
            'err.429_wait': 'Limite atteinte. Veuillez patienter {seconds} secondes avant de réessayer.',
            'err.5xx': 'Le service rencontre une interruption temporaire. Veuillez réessayer dans quelques instants.',
            'err.generic': 'Une erreur est survenue lors du traitement de votre demande.',
            'err.support_ref': 'Réf : {ref}',
            'err.try_again': 'Réessayer',
            'err.refresh_page': 'Actualiser la page',
            'kbd.title': 'Raccourcis clavier',
            'kbd.subtitle': 'Naviguez rapidement dans AML Sentinel au clavier.',
            'kbd.cat_global': 'Contrôles globaux',
            'kbd.cat_nav': 'Aller vers (Appuyez sur G puis la touche)',
            'kbd.open_cmdk': 'Ouvrir la palette de commandes',
            'kbd.open_help': 'Afficher les raccourcis clavier',
            'kbd.toggle_theme': 'Changer de thème (Clair / Sombre / Système)',
            'kbd.close_dialog': 'Fermer la fenêtre ou le menu actif',
            'kbd.go_overview': 'Aller à l’Aperçu Exécutif',
            'kbd.go_triage': 'Aller à la File de Triage',
            'kbd.go_investigations': 'Aller aux Enquêtes',
            'kbd.go_network': 'Aller à l’Explorateur Réseau',
            'kbd.go_customers': 'Aller au Dossier Client 360',
            'kbd.go_sar_queue': 'Aller à la File SAR',
            'kbd.go_audit': 'Aller au Coffre d’Audit',
            'kbd.go_health': 'Aller à la Santé du Système',
        },
        'ar-SA': {
            'nav.home_aria': 'الصفحة الرئيسية لـ Sentinel',
            'nav.overview': 'نظرة عامة',
            'nav.triage': 'الفرز',
            'nav.investigations': 'التحقيقات',
            'nav.network': 'الشبكة',
            'nav.modules': 'الوحدات',
            'nav.search': 'بحث',
            'nav.notifications': 'الإشعارات',
            'nav.profile': 'ملف الحساب',
            'nav.sign_out': 'تسجيل الخروج',
            'nav.group_investigations': 'التحقيقات والتقارير',
            'nav.group_governance': 'الحوكمة والإدارة',
            'nav.customers': 'ملف العميل 360',
            'nav.sar_editor': 'محرر تقارير SAR / STR',
            'nav.sar_queue': 'قائمة رفع تقارير SAR',
            'nav.compliance_ops': 'مركز عمليات الامتثال',
            'nav.rules': 'محرك القواعد والحدود',
            'nav.ml_gov': 'حوكمة الذكاء الاصطناعي',
            'nav.risk_appetite': 'إعدادات تقبّل المخاطر',
            'nav.audit_vault': 'سجل التدقيق غير القابل للتعديل',
            'nav.users_rbac': 'الفريق والصلاحيات',
            'nav.system_health': 'حالة النظام',
            'a11y.skip_to_main': 'تجاوز إلى المحتوى الرئيسي',
            'a11y.shortcuts_btn': 'اختصارات لوحة المفاتيح (?)',
            'a11y.theme_toggle': 'تبديل المظهر ({mode})',
            'a11y.locale_select': 'اختيار لغة العرض',
            'a11y.close': 'إغلاق',
            'a11y.dismiss': 'إغلاق الإشعار',
            'a11y.loading': 'جارٍ تحميل بيانات مساحة العمل…',
            'theme.light': 'فاتح',
            'theme.dark': 'داكن',
            'theme.system': 'النظام',
            'theme.switched': 'تم تغيير المظهر إلى {mode}.',
            'locale.switched': 'تم تغيير اللغة إلى {label}.',
            'cmdk.placeholder': 'ابحث في الحسابات أو القضايا أو التنبيهات أو انتقل إلى وحدة…',
            'cmdk.empty': 'لا توجد حسابات أو قضايا أو تنبيهات مطابقة.',
            'cmdk.footer_hint': '↑↓ تنقل · ↵ فتح · ESC إغلاق',
            'cmdk.theme_switch': 'تبديل المظهر (فاتح / داكن / النظام)',
            'cmdk.shortcuts_open': 'عرض مرجع اختصارات لوحة المفاتيح (?)',
            'notif.heading': 'الإشعارات وتصعيدات SLA',
            'notif.check_sla': 'فحص SLA',
            'notif.mark_all_read': 'تحديد الكل كمقروء',
            'notif.empty': 'كل شيء سليم — لا توجد تصعيدات أو إشعارات حالياً.',
            'net.offline_banner': 'أنت غير متصل بالإنترنت — يتم عرض آخر بيانات محمّلة.',
            'net.offline_queued': 'غير متصل — سيتم مزامنة {count} إجراء معلق تلقائياً عند عودة الاتصال.',
            'net.online_restored': 'تمت استعادة الاتصال. جارٍ تحديث حالة الامتثال.',
            'net.retrying': 'تأخر مؤقت في الخدمة ({reason}). إعادة المحاولة {attempt} من {max} خلال {seconds} ث…',
            'net.retry_recovered': 'تمت استعادة الاتصال بالخدمة.',
            'net.retry_now': 'إعادة المحاولة',
            'net.replay_queue': 'مزامنة الآن',
            'net.ws_reconnecting': 'جارٍ إعادة الاتصال بالبث المباشر…',
            'net.ws_reconnect': 'إعادة الاتصال',
            'opt.saving': 'جارٍ حفظ التغيير…',
            'opt.saved': 'تم حفظ التغييرات.',
            'opt.rolled_back': 'تعذّر حفظ التغيير — تمت استعادة الحالة السابقة.',
            'err.offline': 'يبدو أنك غير متصل بالإنترنت. تحقق من الاتصال وحاول مجدداً.',
            'err.timeout': 'استغرق الطلب وقتاً طويلاً للاستجابة. يرجى المحاولة مرة أخرى.',
            'err.cancelled': 'تم إلغاء الطلب.',
            'err.400': 'يرجى التحقق من البيانات المدخلة والمحاولة مرة أخرى.',
            'err.401': 'انتهت صلاحية جلستك. يرجى تسجيل الدخول مجدداً للمتابعة.',
            'err.403': 'ليس لديك الصلاحية اللازمة لتنفيذ هذا الإجراء.',
            'err.404': 'تعذّر العثور على السجل المطلوب. ربما تم نقله أو أرشفته.',
            'err.408': 'انتهت مهلة انتظار الخادم للطلب. يرجى المحاولة مرة أخرى.',
            'err.409': 'يتعارض هذا الإجراء مع تحديث جارٍ. حدّث الصفحة وحاول مجدداً.',
            'err.412': 'قام محلل آخر بتحديث هذا السجل أثناء تعديلك. حدّث الصفحة قبل الحفظ.',
            'err.413': 'حجم الملف أو البيانات يتجاوز الحد الأقصى المسموح به.',
            'err.415': 'نوع الملف أو التنسيق غير مدعوم.',
            'err.422': 'تتطلب بعض الحقول مراجعة قبل إرسال الطلب.',
            'err.423': 'هذا السجل مقفل حالياً بواسطة محلل آخر.',
            'err.429': 'طلبات كثيرة خلال وقت قصير. يرجى الانتظار بضع ثوانٍ ثم إعادة المحاولة.',
            'err.429_wait': 'تم تجاوز حد الطلبات. يرجى الانتظار {seconds} ثانية قبل إعادة المحاولة.',
            'err.5xx': 'تواجه خدمة الامتثال انقطاعاً مؤقتاً. لم يُفقد عملك — يرجى المحاولة بعد قليل.',
            'err.generic': 'حدث خطأ أثناء تنفيذ طلبك. يرجى المحاولة مرة أخرى.',
            'err.support_ref': 'المرجع: {ref}',
            'err.try_again': 'إعادة المحاولة',
            'err.refresh_page': 'تحديث الصفحة',
            'kbd.title': 'اختصارات لوحة المفاتيح',
            'kbd.subtitle': 'تنقّل بسرعة داخل AML Sentinel باستخدام لوحة المفاتيح.',
            'kbd.cat_global': 'عناصر التحكم العامة',
            'kbd.cat_nav': 'الانتقال إلى مساحة العمل (اضغط G ثم الحرف)',
            'kbd.open_cmdk': 'فتح لوحة الأوامر والبحث الشامل',
            'kbd.open_help': 'عرض اختصارات لوحة المفاتيح',
            'kbd.toggle_theme': 'تبديل المظهر (فاتح / داكن / النظام)',
            'kbd.close_dialog': 'إغلاق النافذة أو القائمة النشطة',
            'kbd.go_overview': 'الانتقال إلى النظرة العامة',
            'kbd.go_triage': 'الانتقال إلى قائمة الفرز',
            'kbd.go_investigations': 'الانتقال إلى التحقيقات',
            'kbd.go_network': 'الانتقال إلى مستكشف الشبكة',
            'kbd.go_customers': 'الانتقال إلى ملف العميل 360',
            'kbd.go_sar_queue': 'الانتقال إلى قائمة SAR',
            'kbd.go_audit': 'الانتقال إلى سجل التدقيق',
            'kbd.go_health': 'الانتقال إلى حالة النظام',
        },
    };

    function resolveSupportedLocale(raw) {
        if (!raw) return DEFAULT_LOCALE;
        const cleaned = String(raw).trim().replace('_', '-');
        const exact = SUPPORTED_LOCALES.find((l) => l.code.toLowerCase() === cleaned.toLowerCase());
        if (exact) return exact.code;
        const langPrefix = cleaned.split('-')[0].toLowerCase();
        const prefixMatch = SUPPORTED_LOCALES.find((l) => l.code.toLowerCase().startsWith(`${langPrefix}-`));
        return prefixMatch ? prefixMatch.code : DEFAULT_LOCALE;
    }

    function detectInitialLocale() {
        try {
            if (global.localStorage) {
                const stored = global.localStorage.getItem(STORAGE_LOCALE_KEY);
                if (stored) return resolveSupportedLocale(stored);
            }
        } catch (_) { /* ignore */ }
        if (typeof navigator !== 'undefined' && navigator.language) {
            return resolveSupportedLocale(navigator.language);
        }
        return DEFAULT_LOCALE;
    }

    let currentLocale = detectInitialLocale();
    let currentTimeZone = (() => {
        try {
            const saved = global.localStorage ? global.localStorage.getItem(STORAGE_TZ_KEY) : null;
            return saved || 'local';
        } catch (_) {
            return 'local';
        }
    })();

    function getLocaleMeta(code) {
        const resolved = resolveSupportedLocale(code || currentLocale);
        return SUPPORTED_LOCALES.find((l) => l.code === resolved) || SUPPORTED_LOCALES[0];
    }

    function getDirection(code) {
        return getLocaleMeta(code).dir;
    }

    function t(key, params = null, localeOverride = null) {
        const loc = localeOverride ? resolveSupportedLocale(localeOverride) : currentLocale;
        const dict = CATALOGS[loc] || CATALOGS[DEFAULT_LOCALE];
        let template = Object.prototype.hasOwnProperty.call(dict, key)
            ? dict[key]
            : (Object.prototype.hasOwnProperty.call(CATALOGS[DEFAULT_LOCALE], key) ? CATALOGS[DEFAULT_LOCALE][key] : key);
        if (params && typeof params === 'object') {
            template = String(template).replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
                return Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match;
            });
        }
        return String(template);
    }

    function applyDocumentLocale() {
        if (typeof document === 'undefined' || !document.documentElement) return;
        const meta = getLocaleMeta(currentLocale);
        document.documentElement.setAttribute('lang', meta.code);
        document.documentElement.setAttribute('dir', meta.dir);
        document.documentElement.dataset.locale = meta.code;
        const select = document.getElementById('sentinel-locale-select');
        if (select && select.value !== meta.code) {
            select.value = meta.code;
        }
    }

    function applyTranslations(root) {
        if (typeof document === 'undefined') return;
        const scope = root || document;
        if (typeof scope.querySelectorAll !== 'function') return;

        scope.querySelectorAll('[data-i18n]').forEach((el) => {
            const key = el.getAttribute('data-i18n');
            if (key) el.textContent = t(key);
        });
        scope.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
            const key = el.getAttribute('data-i18n-placeholder');
            if (key) el.setAttribute('placeholder', t(key));
        });
        scope.querySelectorAll('[data-i18n-title]').forEach((el) => {
            const key = el.getAttribute('data-i18n-title');
            if (key) el.setAttribute('title', t(key));
        });
        scope.querySelectorAll('[data-i18n-aria-label]').forEach((el) => {
            const key = el.getAttribute('data-i18n-aria-label');
            if (key) el.setAttribute('aria-label', t(key));
        });
    }

    function setLocale(nextLocale, { persist = true, announce = true } = {}) {
        const resolved = resolveSupportedLocale(nextLocale);
        const changed = resolved !== currentLocale;
        currentLocale = resolved;
        if (persist) {
            try {
                if (global.localStorage) global.localStorage.setItem(STORAGE_LOCALE_KEY, resolved);
            } catch (_) { /* ignore */ }
        }
        applyDocumentLocale();
        applyTranslations(typeof document !== 'undefined' ? document : null);
        if (typeof global.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
            global.dispatchEvent(new CustomEvent('sentinel:locale-change', {
                detail: { locale: resolved, dir: getDirection(resolved), changed }
            }));
        }
        if (announce && changed && global.SentinelUX && typeof global.SentinelUX.announce === 'function') {
            global.SentinelUX.announce(t('locale.switched', { label: getLocaleMeta(resolved).label }), 'polite');
        }
        return resolved;
    }

    function setTimeZone(tz) {
        const normalized = tz === 'UTC' ? 'UTC' : (tz || 'local');
        currentTimeZone = normalized;
        try {
            if (global.localStorage) global.localStorage.setItem(STORAGE_TZ_KEY, normalized);
        } catch (_) { /* ignore */ }
        return currentTimeZone;
    }

    function getTimeZone() {
        return currentTimeZone;
    }

    // ── Intl Localization Formatters (memoized in bounded Map) ───────────────
    const _fmtCache = new Map();
    function getCachedFormatter(kind, loc, opts, factory) {
        const key = `${kind}:${loc}:${JSON.stringify(opts || {})}`;
        let fmt = _fmtCache.get(key);
        if (!fmt) {
            fmt = factory();
            if (_fmtCache.size >= 64) {
                const oldest = _fmtCache.keys().next().value;
                if (oldest !== undefined) _fmtCache.delete(oldest);
            }
            _fmtCache.set(key, fmt);
        }
        return fmt;
    }

    function formatCurrency(amount, currency = null, opts = {}) {
        const num = Number(amount);
        if (!Number.isFinite(num)) return '—';
        const loc = opts.locale ? resolveSupportedLocale(opts.locale) : currentLocale;
        const curr = String(currency || getLocaleMeta(loc).defaultCurrency || 'USD').toUpperCase();
        const fmtOpts = Object.assign({
            style: 'currency',
            currency: curr,
            currencyDisplay: 'symbol',
        }, opts);
        try {
            return getCachedFormatter('curr', loc, fmtOpts, () => new Intl.NumberFormat(loc, fmtOpts)).format(num);
        } catch (_) {
            return `${num.toFixed(2)} ${curr}`;
        }
    }

    function formatNumber(value, opts = {}) {
        const num = Number(value);
        if (!Number.isFinite(num)) return '—';
        const loc = opts.locale ? resolveSupportedLocale(opts.locale) : currentLocale;
        try {
            return getCachedFormatter('num', loc, opts, () => new Intl.NumberFormat(loc, opts)).format(num);
        } catch (_) {
            return String(num);
        }
    }

    function formatPercent(value, opts = {}) {
        const num = Number(value);
        if (!Number.isFinite(num)) return '—';
        const loc = opts.locale ? resolveSupportedLocale(opts.locale) : currentLocale;
        const fraction = opts.alreadyPercent ? num / 100 : num;
        const cleanOpts = Object.assign({ style: 'percent', maximumFractionDigits: 1 }, opts);
        delete cleanOpts.alreadyPercent;
        try {
            return getCachedFormatter('pct', loc, cleanOpts, () => new Intl.NumberFormat(loc, cleanOpts)).format(fraction);
        } catch (_) {
            return `${(fraction * 100).toFixed(1)}%`;
        }
    }

    function toDateObj(input) {
        if (input instanceof Date) return input;
        if (input === null || input === undefined || input === '') return null;
        const d = new Date(input);
        return Number.isNaN(d.getTime()) ? null : d;
    }

    function formatDate(input, opts = {}) {
        const d = toDateObj(input);
        if (!d) return '—';
        const loc = opts.locale ? resolveSupportedLocale(opts.locale) : currentLocale;
        const tz = opts.timeZone || (currentTimeZone === 'UTC' ? 'UTC' : undefined);
        const fmtOpts = Object.assign({ dateStyle: 'medium' }, tz ? { timeZone: tz } : {}, opts);
        try {
            return getCachedFormatter('date', loc, fmtOpts, () => new Intl.DateTimeFormat(loc, fmtOpts)).format(d);
        } catch (_) {
            return d.toISOString().slice(0, 10);
        }
    }

    function formatDateTime(input, opts = {}) {
        const d = toDateObj(input);
        if (!d) return '—';
        const loc = opts.locale ? resolveSupportedLocale(opts.locale) : currentLocale;
        const tz = opts.timeZone || (currentTimeZone === 'UTC' ? 'UTC' : undefined);
        const fmtOpts = Object.assign({ dateStyle: 'medium', timeStyle: 'short' }, tz ? { timeZone: tz } : {}, opts);
        try {
            return getCachedFormatter('dt', loc, fmtOpts, () => new Intl.DateTimeFormat(loc, fmtOpts)).format(d);
        } catch (_) {
            return d.toISOString();
        }
    }

    function formatRelativeTime(input, nowMs = Date.now(), opts = {}) {
        const d = toDateObj(input);
        if (!d) return '—';
        const loc = opts.locale ? resolveSupportedLocale(opts.locale) : currentLocale;
        const diffSec = Math.round((d.getTime() - nowMs) / 1000);
        const absSec = Math.abs(diffSec);
        const units = [
            { unit: 'year', secs: 31536000 },
            { unit: 'month', secs: 2592000 },
            { unit: 'week', secs: 604800 },
            { unit: 'day', secs: 86400 },
            { unit: 'hour', secs: 3600 },
            { unit: 'minute', secs: 60 },
            { unit: 'second', secs: 1 },
        ];
        const chosen = units.find((u) => absSec >= u.secs) || units[units.length - 1];
        const value = Math.round(diffSec / chosen.secs);
        try {
            return getCachedFormatter('rel', loc, { numeric: 'auto' }, () => new Intl.RelativeTimeFormat(loc, { numeric: 'auto' })).format(value, chosen.unit);
        } catch (_) {
            return `${value} ${chosen.unit}`;
        }
    }

    // Apply <html lang="..." dir="..."> immediately at load time
    applyDocumentLocale();

    if (typeof document !== 'undefined') {
        const hydrate = () => {
            applyDocumentLocale();
            applyTranslations(document);
        };
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', hydrate);
        } else {
            hydrate();
        }
    }

    if (typeof global.addEventListener === 'function') {
        global.addEventListener('storage', (e) => {
            if (e && e.key === STORAGE_LOCALE_KEY && e.newValue) {
                setLocale(e.newValue, { persist: false, announce: false });
            } else if (e && e.key === STORAGE_TZ_KEY && e.newValue) {
                currentTimeZone = e.newValue;
            }
        });
    }

    const api = {
        SUPPORTED_LOCALES,
        CATALOGS,
        t,
        getLocale: () => currentLocale,
        getLocaleMeta,
        getDirection,
        setLocale,
        setTimeZone,
        getTimeZone,
        applyTranslations,
        formatCurrency,
        formatNumber,
        formatPercent,
        formatDate,
        formatDateTime,
        formatRelativeTime,
    };

    global.SentinelI18n = api;
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    }
})(typeof window !== 'undefined' ? window : globalThis);
