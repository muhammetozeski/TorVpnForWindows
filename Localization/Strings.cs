using TorVpnForWindows.Core;

namespace TorVpnForWindows.Localization;

/// <summary>
/// User-facing UI strings, Turkish by default. <see cref="LocManager"/> reflection-writes these
/// fields to <c>lang.tr.xml</c> when it is missing, and — for any other chosen language —
/// overwrites the fields from <c>lang.&lt;code&gt;.xml</c> (e.g. the shipped <c>lang.en.xml</c>).
///
/// To localize a new string: add a public static string field here and a matching
/// &lt;s name="FieldName"&gt; entry in lang.en.xml. Fields are mutable on purpose (reflection sets
/// them); never mark them readonly/const. Interpolated text uses {0},{1}… with string.Format.
/// </summary>
internal static class Strings
{
    public static string SettingProfile = "Ayar profili";
    public static string ProfileHeading = "{0} Profili";
    public static string ProfileShortcut = ".lnk al";
    public static string ProfileShortcutCopied = "\"{0}\" panoya kopyalandı";
    public static string ProfileName = "Profil adı";
    public static string ProfileNew = "Yeni profil";
    public static string ProfileNameInvalid = "Profil adı boş olamaz.";
    public static string SettingReset = "Bu ayarı varsayılana sıfırla";
    public static string ListResetEntries = "Yalnızca bu listenin programlarını sıfırla";
    public static string ListResetMode = "Liste seçimini kapalıya sıfırla; programları koru";
    // ---- window ----
    public static string AppTitle = AppConstants.DisplayName;
    public static string ErrorStartupFailed = "Uygulama başlatılamadı. Ayrıntılar günlük dosyasına kaydedildi.";
    public static string ErrorActionFailed = "İşlem tamamlanamadı. Ayrıntılar günlükte; mevcut ayarlar korundu.";
    public static string ErrorSettingsCorrupt = "Ayar dosyası okunamadı ve değiştirilmeden bırakıldı; uygulama geçici kurtarma ayarlarıyla açıldı.";
    public static string AppSubtitle = "Tüm trafik Tor üzerinden";

    // ---- tabs ----
    public static string TabStatus = "Durum";
    public static string TabSettings = "Ayarlar";
    public static string TabLog = "Günlük";

    // ---- buttons ----
    public static string ButtonConnect = "Bağlan";
    public static string ButtonDisconnect = "Bağlantıyı kes";
    public static string ButtonCancel = "Vazgeç";
    public static string ButtonRetry = "Yeniden dene";
    public static string ButtonNewIdentity = "Yeni devre";

    // ---- connection states ----
    public static string StateDisconnected = "Bağlı değil";
    public static string StatePreparing = "Hazırlanıyor";
    public static string StateBootstrapping = "Tor ağına bağlanılıyor";
    public static string StateEstablishingTunnel = "Tünel kuruluyor";
    public static string StateConnected = "Bağlandı";
    public static string StateDisconnecting = "Bağlantı kesiliyor";
    public static string StateReconnecting = "Yeniden bağlanılıyor";
    public static string StateWaitingForNetwork = "Ağ bekleniyor";
    public static string StateFailed = "Başarısız";

    public static string HintDisconnected = "Trafiğiniz normal şekilde çıkıyor.";
    public static string HintBlockedUntilConnected =
        "İnternet engellendi. Tor bağlanana kadar hiçbir program dışarı çıkamaz.";
    public static string HintConnected = "Bu bilgisayardaki her bağlantı Tor üzerinden geçiyor.";
    public static string HintReconnecting = "Bağlantı baştan kuruluyor.";
    public static string HintReconnectingBlocked =
        "Bağlantı baştan kuruluyor. Tor bağlanana kadar internet engelli.";
    public static string HintWaitingForNetwork = "Bir ağa bağlanınca Tor'a bağlanılacak.";
    public static string HintWaitingForNetworkBlocked =
        "Bir ağa bağlanınca Tor'a bağlanılacak. O zamana kadar internet engelli.";
    public static string HintConnectionFailed = "Bağlantı kurulamadı. Ayrıntılar günlük sekmesinde.";

    // ---- status notices ----
    public static string StatusProfileChanged = "Profil değiştirildi.";
    public static string StatusRestartingConnection = "Bağlantı yeniden başlatılıyor.";
    public static string StatusSettingsChanged = "Ayarlar değiştirildi.";
    public static string StatusNetworkChanged = "Ağ değişti.";
    public static string StatusNetworkLost = "Ağ bağlantısı kesildi.";
    public static string StatusTunnelUnverified = "Tünel açık ancak üzerinden henüz internete ulaşılamadı.";
    public static string StatusTunnelBlocked =
        "Tor çalışıyor ancak tünelden gönderilen trafik bilgisayardan çıkmadan engelleniyor. Başka bir güvenlik yazılımı filtreliyor olabilir.";
    public static string StatusTunnelBlockedByClientsFormat =
        "Trafik bilgisayardan çıkmadan engelleniyor; büyük olasılıkla {0} içindeki bir kill switch engelliyor. Kapatıp ya da bağlantısını kesip yeniden bağlanın.";
    public static string StatusConflictConnectedSuffix = "(bağlı)";
    public static string StatusTunnelBlockedByAdaptersFormat =
        "Trafik bilgisayardan çıkmadan engelleniyor. Başka bir tünel etkin ({0}); istemcisinde kill switch varsa kapatıp yeniden bağlanın.";
    public static string StatusTorStoppedUnexpectedlyFormat = "Tor beklenmedik biçimde durdu (çıkış kodu {0}).";
    public static string StatusTunnelStoppedUnexpectedlyFormat = "Tünel beklenmedik biçimde durdu (çıkış kodu {0}).";

    // ---- status card ----
    public static string StatusEntryAddress = "Giriş adresi";
    public static string StatusExitAddress = "Çıkış adresi";
    public static string StatusExitCountry = "Çıkış ülkesi";
    public static string StatusChecking = "Denetleniyor…";
    public static string StatusUnknown = "Bilinmiyor";
    public static string StatusNotConfirmed = "check.torproject.org bu adresi Tor çıkışı olarak tanımıyor";
    public static string StatusConfirmed = "Tor'a bağlanıldığı check.torproject.org tarafından doğrulandı";
    public static string StatusDownload = "İndirme";
    public static string StatusUpload = "Yükleme";
    public static string StatusTotalFormat = "Toplam {0}";
    public static string StatusMapUnknown = "Çıkış ülkesi belirlenemedi";
    public static string StatusUdpNotice = "Tor yalnızca TCP taşır. UDP reddedilir, uygulamalar TCP'ye döner.";

    // ---- settings: section headers ----
    public static string SectionConnection = "BAĞLANTI";
    public static string SectionNetwork = "AĞ";
    public static string SectionApplication = "UYGULAMA";
    public static string SectionAdvanced = "GELİŞMİŞ";

    // ---- settings: language ----
    public static string SettingLanguage = "Dil";
    public static string LanguageSystem = "Windows'u izle";

    // ---- settings: exit country ----
    public static string SettingExitCountry = "Çıkış ülkesi";
    public static string ExitCountryAny = "Fark etmez";
    public static string SettingExitCountryHint =
        "Tor yalnızca bu ülkedeki çıkış rölelerini kullanır. Az röle bulunan bir ülke seçmek bağlanmayı yavaşlatır, hatta engelleyebilir.";

    // ---- settings: bridges ----
    public static string SettingBridges = "Köprüler";
    public static string BridgeNone = "Kapalı";
    public static string BridgeObfs4 = "obfs4";
    public static string BridgeSnowflake = "Snowflake";
    public static string BridgeMeek = "meek";
    public static string BridgeCustom = "Kendi listem";
    public static string SettingBridgesHint =
        "Köprüler, Tor kullandığınızı ağınızı yöneten taraftan gizler. Yerleşik listeler Tor Project'ten çekilip önbelleğe alınır.";
    public static string SettingBridgesCustomHint =
        "Her satıra bir köprü satırı. bridges.torproject.org adresinden alabilirsiniz.";
    public static string MeekFrontLabel = "Görünen adres";
    public static string MeekFrontHint =
        "meek, bağlantıyı bu sitenin adı altında kurar. Ağı izleyen taraf bu adı görür, Tor'a dair bir şey görmez. Karışık seçildiğinde her denemede sıra karışır.";
    public static string MeekFrontDefault = "Tor Project'in yayınladığı";
    public static string MeekFrontMixed = "Karışık";
    public static string BridgeFallbackTitleFormat = "Koşullu geçiş kuralları ({0})";
    public static string BridgeFallbackHint =
        "Seçili köprü süresinde bağlanamazsa açık adımlar sırayla denenir. Sıra için satırı sürükleyin.";
    public static string BridgeFallbackCustomEmpty = "(liste boş)";
    public static string BridgeFallbackAddStep = "+ Adım";
    public static string BridgeFallbackStartLabel = "Başlangıç";
    public static string BridgeFallbackIfFailsSuffix = "sn bağlanamazsa ↓";
    public static string BridgeFallbackSecondsUnit = "sn";
    public static string BridgeFallbackEndLabel = "Sonunda";
    public static string BridgeFallbackEndRestart = "VPN bağlantısını baştan başlat";
    public static string BridgeFallbackEndStayFormat = "{0} üzerinde kal (sürekli dene)";
    public static string BridgeDirectLabel = "Doğrudan Tor";
    public static string PillPrimaryStepFormat = "{0}/{1} · {2}";
    public static string PillFallbackStepFormat = "Yedek {0}/{1} · {2}";
    public static string PillTerminalStayFormat = "Kalıcı · {0}";
    public static string PillNextStepFormat = "Sıradaki: {0}";
    public static string PillSecondsLeftFormat = "{0} sn";
    public static string PillConnectedPrimaryFormat = "Köprü: {0}";
    public static string PillConnectedFallbackFormat = "Yedek köprü: {0}";
    public static string PillConnectedStayFormat = "Kalıcı yedek: {0}";

    // ---- settings: toggles ----
    public static string SettingKillSwitch = "Bağlantı düştüğünde interneti engelle";
    public static string SettingKillSwitchHint =
        "Tor bağlantısı yokken tüm internet kapalı kalır. Ağ geri geldiğinde de Tor'a bağlanana kadar kapalı kalmaya devam eder.";
    public static string SettingStrictRoute = "Sıkı yönlendirme";
    public static string SettingStrictRouteHint =
        "Diğer tüm bağdaştırıcılarda DNS'i engeller. Yalnızca VirtualBox gibi bir şeyi bozuyorsa kapatın.";
    public static string SettingAllowLan = "Yerel ağa izin ver";
    public static string SettingAllowLanHint =
        "Bağlıyken yazıcı, ağ deposu ve modeminize erişilebilir kalır.";
    public static string SettingAutoConnect = "Açılışta bağlan";
    public static string SettingMinimizeToTray = "Kapatınca bildirim alanına in";
    public static string SettingStartMinimized = "Simge durumunda başlat";

    // ---- settings: program lists ----
    public static string SettingInternetLists = "İnternet erişimi";
    public static string SettingInternetListsHint =
        "Güvenlik duvarı gibi çalışır; program kuralları her zaman, web sitesi kuralları Tor bağlıyken geçerlidir. Beyaz liste açıkken yalnızca listedekiler internete çıkabilir; kara liste açıkken listedekiler engellenir.";
    public static string SettingTunnelLists = "Tünel";
    public static string SettingTunnelListsHint =
        "Beyaz liste açıkken yalnızca listedeki programlar ve web siteleri Tor'dan geçer. Kara liste açıkken listedeki programlar ve web siteleri (VPN istisnası) doğrudan normal bağlantıdan çıkar.";
    public static string ListWhite = "Beyaz liste";
    public static string ListBlack = "Kara liste";
    public static string ListEdit = "Düzenle";
    public static string ListCountFormat = "{0} program";
    public static string ListCountNone = "Program yok";
    public static string ListCountWebsitesFormat = "{0} web sitesi";
    public static string ListCountBothFormat = "{0} program, {1} web sitesi";
    public static string ListCountEmpty = "Kural yok";
    public static string ListTabPrograms = "Programlar";
    public static string ListTabWebsites = "Web siteleri";
    public static string WebsiteDomainPlaceholder = "Alan adı, IP veya adres (ör. gemini.google.com)";
    public static string WebsiteScopeSubdomains = "Alt alan adları dahil";
    public static string WebsiteScopeExact = "Yalnızca tam adres";
    public static string WebsiteRulesHeader = "LİSTEDEKİ WEB SİTELERİ";
    public static string WebsiteRulesEmpty =
        "Bu listede web sitesi yok. Yukarıya alan adı, IP veya adres yazıp Ekle'ye basın.";
    public static string WebsiteInvalidDomain = "Geçerli bir alan adı, IP veya HTTP/HTTPS adresi girin: {0}";
    public static string WebsiteTorOnlyCannotBypass =
        ".onion ve .exit adresleri yalnızca Tor üzerinden çözülebilir; tünel kara listesine eklenemez.";
    public static string WebsiteFilteringToggleLabel = "Web sitesi kuralları etkin";
    public static string WebsiteExtensionButton = "Chrome eklentisi";
    public static string WebsiteExtensionHint =
        "Sol tık siteyi Tünel kara listesine (istisna) ekler/çıkarır; sağ tık istediğiniz filtre listesinde açar.";
    public static string WebsiteExtensionPathCopied = "Chrome eklenti klasörü panoya kopyalandı: {0}";
    public static string ExtensionReadOnlyProfile =
        "Varsayılan profil salt okunurdur. Değişiklik için düzenlenebilir bir profil seçin.";
    public static string ExtensionMenuEnabled = "Web sitesi kuralları etkin";
    public static string ExtensionMenuOpenSelector = "Filtre listesinde düzenle…";
    public static string ExtensionTooltipDefault = "Tor VPN: Tünel istisnası eklemek için sol tıkla";
    public static string ExtensionTooltipDisabled = "Tor VPN: Web sitesi kuralları pasif";
    public static string ExtensionTooltipDirect = "Tor VPN: Tünel kara listesinde / VPN istisnası (çıkarmak için tıkla)";
    public static string ExtensionTooltipTorRule = "Tor VPN: Tünel beyaz listesinde";
    public static string ExtensionTooltipBlock = "Tor VPN: İnternet erişimi engelli";

    // ---- program list window ----
    public static string ListWindowInternetWhite = "İnternet beyaz listesi";
    public static string ListWindowInternetWhiteHint = "Beyaz liste açıkken yalnızca bu programlar internete çıkabilir.";
    public static string ListWindowInternetBlack = "İnternet kara listesi";
    public static string ListWindowInternetBlackHint = "Kara liste açıkken bu programlar internete hiç çıkamaz.";
    public static string ListWindowTunnelWhite = "Tünel beyaz listesi";
    public static string ListWindowTunnelWhiteHint = "Beyaz liste açıkken yalnızca bu programlar Tor'dan geçer.";
    public static string ListWindowTunnelBlack = "Tünel kara listesi";
    public static string ListWindowTunnelBlackHint = "Kara liste açıkken bu programlar Tor'dan geçmez, normal bağlantıdan çıkar.";
    public static string ListWindowMatchNote =
        "Programlar tam exe konumuna göre eşleşir. Aynı adlı başka bir konumdaki program bu listeden etkilenmez.";
    public static string ListWindowListed = "LİSTEDEKİ PROGRAMLAR";
    public static string ListWindowRunning = "AÇIK PROGRAMLAR";
    public static string ListWindowSearch = "Ara";
    public static string ListWindowRefresh = "Yenile";
    public static string ListWindowAdd = "Ekle";
    public static string ListWindowRemove = "Kaldır";
    public static string ListWindowAlreadyListed = "Listede";
    public static string ListWindowBrowse = "Exe dosyası seç…";
    public static string ListWindowClose = "Kapat";
    public static string ListWindowEmpty =
        "Bu listede program yok. Aşağıdaki açık programlardan ya da exe dosyası seçerek ekleyebilirsiniz.";
    public static string ListWindowLoading = "Açık programlar okunuyor…";
    public static string ListWindowNoMatch = "Aramaya uyan açık program yok.";
    public static string ListWindowFileMissing = "Bu konumda dosya yok";
    public static string ListWindowFileFilter = "Programlar (*.exe)|*.exe";
    public static string ListWindowCannotResolve = "Şu dosyanın konumu okunamadı: {0}";

    // ---- settings: advanced ----
    public static string SettingTunName = "Bağdaştırıcı adı";
    public static string SettingMtu = "MTU";
    public static string SettingRestartNeeded = "Değişiklikler bir sonraki bağlantıda geçerli olur.";

    // ---- settings: detailed [ShowInUI] panel ----
    public static string AdvancedCardTitle = "Ayrıntılı ayarlar";
    public static string AdvancedCardHint =
        "Dayanıklılık, zaman aşımı ve ağ eşikleri. Yalnızca değiştirdiğiniz değerler profile yazılır.";
    public static string AdvancedResetAll = "Tümünü sıfırla";
    public static string AdvancedModifiedCountFormat = "{0} özel";
    public static string AdvancedSearchPlaceholder = "Ayar veya değişken ara…";
    public static string AdvancedNoMatch = "Aramaya uyan ayar yok.";
    public static string AdvancedDefaultTooltipFormat = "Varsayılan: {0}";
    public static string AdvancedRangeTooltipFormat = "Aralık: {0} – {1}";
    public static string AdvancedSectionConnection = "BAĞLANTI VE DAYANIKLILIK";
    public static string AdvancedSectionTor = "TOR VE KÖPRÜLER";
    public static string AdvancedSectionTunnel = "TÜNEL VE ŞİFRELİ DNS";
    public static string AdvancedSectionProcesses = "SÜREÇLER VE GÜNLÜK";

    public static string AdvUnitSeconds = "sn";
    public static string AdvUnitMilliseconds = "ms";
    public static string AdvUnitMinutes = "dk";
    public static string AdvUnitHours = "sa";
    public static string AdvUnitDays = "gün";
    public static string AdvUnitBytes = "B";
    public static string AdvUnitPercent = "%";
    public static string AdvUnitLines = "satır";

    public static string AdvVpnServiceRetryBackoffSeconds = "Yeniden deneme bekleme basamakları";
    public static string AdvVpnServiceStageSwitchDelay = "Köprü adımları arası geçiş beklemesi";
    public static string AdvVpnServiceMinStageRemainingSlice = "Yeni deneme için gereken en az kalan adım süresi";
    public static string AdvVpnServiceNewIdentityDelay = "Yeni devre sonrası çıkış kontrol beklemesi";
    public static string AdvVpnServiceStallPollInterval = "Bootstrap takılma kontrol aralığı";
    public static string AdvVpnServiceStallByteThreshold = "İlerleme sayılacak en az okunan veri";
    public static string AdvVpnServiceDefaultStallAllowance = "Standart / obfs4 takılma zaman aşımı";
    public static string AdvVpnServiceMeekStallAllowance = "meek takılma zaman aşımı";
    public static string AdvVpnServiceSnowflakeStallAllowance = "Snowflake takılma zaman aşımı";
    public static string AdvVpnServiceNetworkWaitPollInterval = "Ağ yokken yoklama aralığı";
    public static string AdvVpnServiceHealthCheckInterval = "Canlı devre sağlık kontrol aralığı";
    public static string AdvVpnServiceHealthFailuresBeforeGivingUp = "Yeniden başlatma öncesi ardışık devre hatası";
    public static string AdvVpnServiceRouteFailuresBeforeGivingUp = "Yeniden başlatma öncesi sing-box rota hatası";
    public static string AdvVpnServiceTunnelProbeUrls = "Tünel doğrulama hedef adresleri";
    public static string AdvVpnServiceTunnelProbeAttempts = "Tünel doğrulama deneme sayısı";
    public static string AdvVpnServiceTunnelProbeConnectTimeout = "Tünel doğrulama bağlantı zaman aşımı";
    public static string AdvVpnServiceTunnelProbeRequestTimeout = "Tünel doğrulama istek zaman aşımı";
    public static string AdvVpnServiceTunnelProbeRetryDelay = "Tünel doğrulama denemeler arası bekleme";
    public static string AdvVpnServiceStatsPollInterval = "Trafik hız sayacı yenileme aralığı";
    public static string AdvVpnServiceStatsErrorDelay = "Trafik sayacı hata sonrası bekleme";
    public static string AdvVpnServiceMaxConsecutivePreControlFailures = "Kontrol portu öncesi azami yerel yeniden deneme";
    public static string AdvVpnServiceShutdownCommandGateTimeout = "Kapanışta devam eden komut bekleme süresi";
    public static string AdvVpnServiceDiscoveryFastWindow = "Alt süreç hızlı keşif süresi";
    public static string AdvVpnServiceDiscoveryFastPollInterval = "Alt süreç hızlı keşif yoklama aralığı";
    public static string AdvVpnServiceDiscoverySlowPollInterval = "Alt süreç normal keşif yoklama aralığı";

    public static string AdvNetworkWatcherSettleTime = "Ağ değişimi durulma beklemesi";

    public static string AdvResilienceSyncMaxRetries = "Senkron dosya işlemi yeniden deneme sayısı";
    public static string AdvResilienceSyncRetryDelay = "Senkron yeniden deneme taban gecikmesi";
    public static string AdvResilienceAsyncDefaultRetries = "Asenkron işlem varsayılan yeniden deneme sayısı";
    public static string AdvResilienceAsyncRetryDelay = "Asenkron yeniden deneme taban gecikmesi";
    public static string AdvResilienceDefaultAttemptTimeout = "Asenkron tek deneme zaman aşımı";
    public static string AdvResilienceDefaultTotalTimeout = "Asenkron toplam işlem zaman aşımı";

    public static string AdvTorRunnerBootstrapPollInterval = "Tor bootstrap yoklama aralığı";
    public static string AdvTorRunnerEarlyBridgeFailureMaxProgress = "Ölü köprüyü erken kesme tavan yüzdesi";
    public static string AdvTorRunnerControlPortTimeout = "Tor kontrol portu açılış zaman aşımı";
    public static string AdvTorRunnerControlPortPollInterval = "Tor kontrol portu açılış yoklama aralığı";

    public static string AdvTorControlClientCookiePollAttempts = "Kontrol çerezi okuma azami deneme sayısı";
    public static string AdvTorControlClientCookiePollInterval = "Kontrol çerezi okuma aralığı";
    public static string AdvTorControlClientCommandTimeout = "Kontrol portu komut yanıt zaman aşımı";
    public static string AdvTorControlClientReaderStopTimeout = "Kontrol okuyucu kapanış beklemesi";

    public static string AdvBridgeProviderCacheLifetime = "İndirilen köprü önbelleği geçerlilik süresi";
    public static string AdvBridgeProviderDirectPlanTimeout = "Doğrudan Tor bağlantı adım süresi";
    public static string AdvBridgeProviderRefreshConnectTimeout = "Köprü listesi yenileme bağlantı zaman aşımı";
    public static string AdvBridgeProviderRefreshRequestTimeout = "Köprü listesi yenileme istek zaman aşımı";

    public static string AdvBridgeNameResolverMaxConcurrentLookups = "Eşzamanlı şifreli köprü DNS sorgu sınırı";

    public static string AdvSessionEndpointsOnionMapRange = ".onion sanal IPv4 eşleme aralığı";

    public static string AdvSingBoxRunnerAdapterGoneTimeout = "Eski sanal bağdaştırıcı silinme beklemesi";
    public static string AdvSingBoxRunnerAdapterUpTimeout = "Sanal bağdaştırıcı açılış zaman aşımı";
    public static string AdvSingBoxRunnerAdapterPollInterval = "Sanal bağdaştırıcı açılış yoklama aralığı";
    public static string AdvSingBoxRunnerAdapterAddressSettleDelay = "Sanal bağdaştırıcı adres oturma payı";
    public static string AdvSingBoxRunnerMaxRecoveryAttempts = "Tünel bağdaştırıcı azami kurtarma denemesi";

    public static string AdvSingBoxConfigBuilderTunIpv4 = "Tünel IPv4 adresi (CIDR)";
    public static string AdvSingBoxConfigBuilderTunIpv6 = "Tünel IPv6 adresi (CIDR)";
    public static string AdvSingBoxConfigBuilderLogLevel = "sing-box günlük seviyesi";
    public static string AdvSingBoxConfigBuilderPrivateRanges = "Yerel ağ (LAN) dışlama CIDR aralıkları";

    public static string AdvEncryptedDnsDefaultResolvers = "Şifreli DoH sunucu IP sırası";
    public static string AdvEncryptedDnsTimeout = "Şifreli DNS tek sorgu zaman aşımı";
    public static string AdvEncryptedDnsQueryRetryCount = "Şifreli DNS sunucu başına yeniden deneme";
    public static string AdvEncryptedDnsTotalTimeout = "Şifreli DNS sunucu başına toplam zaman aşımı";
    public static string AdvEncryptedDnsConnectTimeout = "Şifreli DNS TCP bağlantı zaman aşımı";
    public static string AdvEncryptedDnsUnhealthyResolverCooldown = "Yanıtsız DoH sunucusu bekletme süresi";
    public static string AdvEncryptedDnsMaxCnameDepth = "Şifreli DNS azami CNAME zincir derinliği";

    public static string AdvNetworkProbeAdapterGonePollInterval = "Bağdaştırıcı kapanış kontrol aralığı";

    public static string AdvWfpSessionTransactionTimeout = "WFP güvenlik duvarı işlem zaman aşımı";

    public static string AdvExitIpCheckerConnectTimeout = "Çıkış IP kontrolü bağlantı zaman aşımı";
    public static string AdvExitIpCheckerRequestTimeout = "Çıkış IP kontrolü istek zaman aşımı";

    public static string AdvChildProcessGracefulStopTimeout = "Alt süreç nazik kapanış beklemesi";
    public static string AdvChildProcessKillAttemptTimeout = "Alt süreç zorla sonlandırma deneme süresi";
    public static string AdvChildProcessKillTotalTimeout = "Alt süreç zorla sonlandırma toplam süresi";
    public static string AdvChildProcessJobTerminateTimeout = "Windows Job sonlandırma beklemesi";

    public static string AdvChildProcessRegistryLeftoverKillTimeout = "Kalıntı alt süreç sonlandırma beklemesi";

    public static string AdvBinariesVersionProbeTimeout = "Yardımcı araç sürüm sorgu zaman aşımı";

    public static string AdvLoggerMaxInMemory = "Bellekte tutulan azami günlük satırı";
    public static string AdvLoggerMaxFileBytes = "Günlük dosyası döndürme boyutu";
    public static string AdvLoggerRepeatsBeforeCollapsing = "Tekrarlayan günlük satırı özetleme eşiği";
    public static string AdvLoggerRepeatSummaryInterval = "Tekrarlayan günlük özeti yenileme aralığı";

    public static string AdvAppExitShutdownTimeout = "Uygulama kapanışında tünel temizleme süresi";

    public static string AdvDomainRouterSniffFirstByteTimeout = "Alan adı ilk bayt bekleme süresi";
    public static string AdvDomainRouterSniffRecordCompletionTimeout = "Parçalı TLS/HTTP okuma zaman aşımı";
    public static string AdvDomainRouterDnsQueryTimeout = "Alan adı yönlendirici DNS zaman aşımı";
    public static string AdvExtensionBridgeServerPreferredPort = "Chrome eklentisi yerel bağlantı portu";

    // ---- settings & dropdown tooltips ----
    public static string TipProfileCombo = "Ayarların ayrı bir küme olarak saklandığı profili seçer. Örneğin iş, okul veya kısıtlı Wi-Fi ağları için farklı köprü, ülke ve istisna listeleri oluşturup tek tıkla geçiş yapabilirsiniz.";
    public static string TipProfileDefaultItem = "Bu profil fabrika ayarlarıyla gelir ve değiştirilemez; tüm ayarlar salt okunurdur. Değişiklik yapmak için '+' düğmesiyle yeni bir profil oluşturun.";
    public static string TipProfileCustomItem = "Bu profil düzenlenebilir; köprü, ülke, program/site listeleri ve gelişmiş değerler yalnızca bu profilde saklanır ve başka profilleri etkilemez.";
    public static string TipNewProfileButton = "Düzenlenebilir yeni bir ayar profili oluşturur ve adını hemen yazabilmeniz için isim kutusuna odaklanır. Örneğin 'Ev' veya 'Kısıtlı Ağ' gibi ayrı profiller açabilirsiniz.";
    public static string TipProfileNameBox = "Etkin profilin adını değiştirir (boş bırakılamaz ve başka bir profille aynı olamaz). Değişiklik Enter'a bastığınızda veya kutudan çıktığınızda kaydedilir.";
    public static string TipProfileShortcutButton = "Bu profili doğrudan açan bir .lnk kısayolu oluşturur ve dosyayı panoya kopyalar. Masaüstüne yapıştırıp çift tıkladığınızda uygulama bu profil seçili olarak başlar.";

    public static string TipLanguageCombo = "Uygulamanın arayüz, sekme, bildirim alanı ve ipucu metinlerinin hangi dilde gösterileceğini belirler. Değişiklik anında uygulanır ve yeniden bağlanmayı gerektirmez.";
    public static string TipLanguageSystemItem = "Windows'un görüntüleme dilini kullanır. Windows İngilizce ise arayüz İngilizce, Türkçe veya desteklenmeyen başka bir dilde ise Türkçe açılır.";
    public static string TipLanguageExplicitItemFormat = "Windows dilinden bağımsız olarak uygulama arayüzünü doğrudan {0} dilinde gösterir.";

    public static string TipExitCountryCombo = "Tor devresinin internete çıkacağı son düğümün (exit relay) hangi ülkede olacağını belirler. Sitenin gördüğü IP adresi bu ülkeden görünür.";
    public static string TipExitCountryAnyItem = "Tor tüm dünyadaki çıkış düğümlerini otomatik seçer. Genellikle en hızlı, en kararlı ve en yüksek gizlilik sağlayan seçenektir.";
    public static string TipExitCountrySpecificItemFormat = "Yalnızca {0} ({1}) içindeki Tor çıkış düğümleri kullanılır (StrictNodes etkin). Seçilen ülkede az düğüm varsa bağlantı yavaşlayabilir veya kurulamayabilir.";

    public static string TipBridgeCombo = "İnternet sağlayıcınız veya ağ yöneticiniz Tor kullandığınızı doğrudan gördüğünde ya da engellediğinde hangi gizleme yönteminin kullanılacağını belirler. Seçim bir sonraki veya etkin bağlantıya uygulanır.";
    public static string TipBridgeNoneItem = "Köprü kullanmadan doğrudan halka açık Tor giriş düğümlerine bağlanır. Sansür olmayan ağlarda en hızlı yöntemdir; ancak ağ yöneticisi Tor trafiği olduğunu görebilir.";
    public static string TipBridgeObfs4Item = "Trafiği rastgele görünen veriye dönüştürür ve Tor imzasını gizler. Çoğu kısıtlı ağda iyi hız ve kararlılık sunduğu için genellikle ilk denenecek köprüdür.";
    public static string TipBridgeSnowflakeItem = "Trafiği gönüllülerin tarayıcıları üzerinden WebRTC bağlantısı olarak geçirir. obfs4 engellendiğinde işe yarar; ancak gönüllü eşleşmesi nedeniyle ilk bağlantı daha uzun sürebilir.";
    public static string TipBridgeMeekItem = "Bağlantıyı büyük bir bulut/CDN alan adının HTTPS trafiği gibi gösterir. Sıkı sansürlü ağlarda erişim sağlar; ancak bant genişliği sınırlı olduğundan genellikle diğer köprülerden yavaştır.";
    public static string TipBridgeCustomItem = "Yalnızca aşağıdaki kutuya yapıştırdığınız köprü satırlarını kullanır. Örneğin bridges.torproject.org adresinden veya Telegram/e-posta ile aldığınız özel obfs4/webtunnel satırları için uygundur.";
    public static string TipBridgeCustomEmptyNote = "(Henüz özel köprü satırı girilmedi; kutuya en az bir satır ekleyene kadar bu mod kullanılamaz.)";

    public static string TipMeekFrontCombo = "meek bağlantısı kurulurken TLS/HTTPS isteğinin dışarıdan hangi alan adına gidiyormuş gibi görüneceğini seçer. Ağdaki filtre bu alan adını görür, arkadaki Tor adresini görmez.";
    public static string TipMeekFrontDefaultItem = "Tor Project'in yerleşik meek satırında yayınladığı varsayılan görünen alan adını değiştirmez.";
    public static string TipMeekFrontMixedItem = "Her bağlantı denemesinde bilinen görünen alan adlarının sırasını rastgele karıştırır; tek bir alan adı engellenmişse diğerlerinin denenmesini sağlar.";
    public static string TipMeekFrontSpecificItemFormat = "meek bağlantısını {0} alan adı üzerinden kurar ({1}). Ağı izleyen taraf bu alan adını görür; yalnızca o alan adına erişim engelli değilse çalışır.";
    public static string TipCustomBridgeBox = "Her satıra bir köprü satırı yapıştırın (ör. 'obfs4 IP:port parmak_izi cert=... iat-mode=0'). Kutudan çıktığınızda veya Bağlan'a bastığınızda geçerli satırlar profile kaydedilir.";

    public static string TipKillSwitch = "Windows Güvenlik Duvarı (WFP) üzerinden Tor dışındaki tüm çıkışı engeller. Örneğin Wi-Fi koptuğunda, uyku modundan çıkıldığında veya Tor çöktüğünde hiçbir program gerçek IP'nizle internete sızmaz. Bağlantı yokken bile internetin kapalı kalmasını istemiyorsanız kapatın.";
    public static string TipStrictRoute = "Tor dışındaki diğer ağ bağdaştırıcılarından (Ethernet/Wi-Fi) DNS sızıntısı çıkmasını engeller. Normal kullanımda açık bırakın; yalnızca VirtualBox, Hyper-V veya şirket VPN'i gibi sanal bağdaştırıcılarda sorun çıkarırsa kapatın.";
    public static string TipAllowLan = "192.168.x.x, 10.x.x.x ve 172.16.x.x gibi özel yerel ağ adreslerini tünelin dışında bırakır. Açıkken modem arayüzüne, yerel yazıcıya veya ağ diskine (NAS) erişebilirsiniz; kapalıyken bunlar da engellenir.";
    public static string TipWebsiteFilteringToggle = "İnternet erişimi ve Tünel kartlarındaki tüm web sitesi (alan adı) kurallarını tek anahtarla duraklatır veya yeniden açar. Program (.exe) kurallarından ve listedeki kayıtlı sitelerden bağımsızdır; kapatıldığında siteler silinmez.";
    public static string TipChromeExtensionButton = "Eşlik eden Chrome eklentisinin bulunduğu klasörü açar ve yolunu panoya kopyalar. Chrome'da 'Paketlemeden yükle' ile eklentiyi kurarak açık sekmeyi tek tıkla Tünel kara listesine (VPN istisnası) ekleyip çıkarabilirsiniz.";
    public static string TipAutoConnect = "Uygulama açılır açılmaz Bağlan düğmesine basılmış gibi Tor bağlantısını başlatır. Bilgisayar açılışında korumanın otomatik devreye girmesi için kullanın.";
    public static string TipMinimizeToTray = "Sağ üstteki X düğmesine bastığınızda uygulamayı ve açık Tor tünelini kapatmak yerine saatin yanındaki bildirim alanına gizler. Tamamen çıkmak için simgeye sağ tıklayıp Çık seçin.";
    public static string TipStartMinimized = "Uygulama başlatıldığında ana pencereyi göstermeden doğrudan saatin yanındaki bildirim alanında açılır. Windows başlangıcına eklenmiş kurulumlarda pencerenin ekranda belirmemesi için uygundur.";
    public static string TipTunNameBox = "Windows Ağ Bağlantıları ekranında oluşturulan sanal Wintun bağdaştırıcısının adı (varsayılan: TorVPN). Aynı adla eski bir bağdaştırıcı takılı kalmışsa veya başka bir araçla çakışıyorsa değiştirebilirsiniz. Bir sonraki bağlantıda uygulanır.";
    public static string TipMtuBox = "Sanal tünelden geçen tek bir ağ paketinin azami boyutu (bayt, 576–9000 arası; varsayılan 1420). Bazı siteler veya indirmeler bağlantıda yarıda takılıyorsa 1280 veya 1360 denemek yardımcı olur. IPv6 etkinse en az 1280 kullanılır.";

    public static string TipBridgeFallbackAddStep = "Seçili köprü ve mevcut adımlar süreleri içinde bağlanamazsa denenecek yeni bir yedek köprü adımı ekler (en fazla 8 adım). Yeni adım, henüz kullanılmayan bir köprü türünü otomatik seçer.";
    public static string TipBridgeFallbackReset = "Yalnızca şu an seçili olan başlangıç köprüsünün bekleme süresini, yedek adımlarını ve bitiş davranışını fabrika varsayılanlarına döndürür; diğer köprü modlarının kurallarını etkilemez.";
    public static string TipBridgeFallbackPrimaryTimeout = "Üstte seçili olan ana köprüye verilecek azami bağlantı süresi (10–3600 sn). Bu sürede Tor %100'e ulaşamazsa aşağıdaki ilk açık yedek adıma geçilir.";
    public static string TipBridgeFallbackStepModeCombo = "Bu yedek adımda hangi köprü yönteminin deneneceğini seçer. 'Kendi listem' seçiliyse ve özel köprü kutusu boşsa bu adım atlanır.";
    public static string TipBridgeFallbackStepTimeout = "Bu yedek adımın bağlanması için ayrılan süre (10–3600 sn). Örneğin 60 sn içinde Tor hazır olmazsa bir sonraki açık adıma geçilir.";
    public static string TipBridgeFallbackStepToggle = "Bu adımı listeden silmeden geçici olarak devre dışı bırakır veya yeniden etkinleştirir. Kapalı adımlar bağlantı zincirinde atlanır.";
    public static string TipBridgeFallbackStepRemove = "Bu yedek adım satırını zincirden kalıcı olarak siler. İsterseniz '+ Adım' ile sonradan yeniden ekleyebilirsiniz.";
    public static string TipBridgeFallbackDragGrip = "Bu satırı yukarı veya aşağı sürükleyerek yedek köprülerin denenme sırasını değiştirir. Üstteki satırlar daha önce denenir.";
    public static string TipBridgeFallbackEndCombo = "Başlangıç köprüsü ve tüm açık yedek adımlar süresi içinde bağlanamazsa uygulama davranışının ne olacağını seçer.";
    public static string TipBridgeFallbackEndRestartItem = "Tüm adımlar denendikten sonra bekleme aralığıyla başa dönerek seçili ana köprüden itibaren döngüyü yeniden başlatır. Ağ düzeldiğinde ana tercihinize geri döner.";
    public static string TipBridgeFallbackEndStayItemFormat = "Tüm yedek adımlar başarısız olduğunda döngüyü başa sarmak yerine {0} modunda kalır ve bağlantı kurulana kadar bu modda denemeye devam eder.";

    public static string TipInternetWhiteEdit = "Yalnızca bu listedeki program ve web sitelerine internet izni veren beyaz listeyi açar. Hem .exe dosyalarını hem de alan adlarını (ör. github.com) düzenleyebilirsiniz.";
    public static string TipInternetWhiteToggle = "İnternet erişiminde beyaz listeyi açar/kapatır. Program kuralları Tor kapalıyken bile çalışır; açıkken listede olmayan programlar internete çıkamaz. Kara liste de açıksa listedeki beyaz öğelerden kara listede olanlar ayrıca engellenir.";
    public static string TipInternetWhiteReset = "İnternet beyaz listesindeki tüm kayıtlı program ve web sitelerini temizler. Açık/kapalı anahtar durumunu ve kara listeyi değiştirmez.";
    public static string TipInternetBlackEdit = "Bu listedeki program ve web sitelerinin internete çıkışını tamamen engelleyen kara listeyi açar. Örneğin bir oyunun veya uygulamanın hem normal hem Tor internetini kesmek için kullanılır.";
    public static string TipInternetBlackToggle = "İnternet erişiminde kara listeyi açar/kapatır. Program kuralları her zaman, web sitesi kuralları Tor bağlıyken geçerlidir. Beyaz liste de açıksa beyaz liste izin verilen kapsamı belirler, kara liste içinden engel çıkarır.";
    public static string TipInternetBlackReset = "İnternet kara listesindeki tüm kayıtlı program ve web sitelerini temizler. Açık/kapalı anahtar durumunu ve beyaz listeyi değiştirmez.";
    public static string TipInternetModeReset = "İnternet erişimi için hem beyaz liste hem kara liste anahtarını kapatır; eklediğiniz program ve web siteleri silinmeden saklanır.";

    public static string TipTunnelWhiteEdit = "Yalnızca bu listedeki program ve web sitelerini Tor tünelinden geçiren beyaz listeyi açar. Listede olmayan diğer tüm trafik normal internet bağlantınızdan çıkar.";
    public static string TipTunnelWhiteToggle = "Tünel beyaz listesini açar/kapatır. Yalnızca listedeki programlar ve siteler Tor kullanır, geri kalanlar doğrudan bağlanır. Kara liste de açıksa beyaz kapsamdakilerden kara listede olanlar Tor dışı bırakılır.";
    public static string TipTunnelWhiteReset = "Tünel beyaz listesindeki tüm kayıtlı program ve web sitelerini temizler. Açık/kapalı anahtar durumunu ve kara listeyi değiştirmez.";
    public static string TipTunnelBlackEdit = "Tor tünelinin dışında kalacak (VPN istisnası) program ve web sitelerini düzenler. Örneğin bankacılık sitesi veya yerel oyunların kendi gerçek IP'nizle doğrudan çıkmasını sağlar.";
    public static string TipTunnelBlackToggle = "Tünel kara listesini açar/kapatır. Açıkken listedeki programlar ve web siteleri Tor yerine normal bağlantınızı kullanır. Beyaz liste de açıksa yalnızca beyaz listedekiler Tor'a girer, kara liste içinden doğrudan istisna çıkarır.";
    public static string TipTunnelBlackReset = "Tünel kara listesindeki tüm kayıtlı program ve web sitelerini temizler. Açık/kapalı anahtar durumunu ve beyaz listeyi değiştirmez.";
    public static string TipTunnelModeReset = "Tünel listesi için hem beyaz liste hem kara liste anahtarını kapatır (tüm trafik tekrar Tor'a döner); eklediğiniz program ve web siteleri silinmeden saklanır.";

    public static string TipAdvancedHeader = "Zaman aşımı, yeniden deneme ve dahili ağ eşiklerini içeren gelişmiş ayar panelini açar veya kapatır. Değiştirmediğiniz ayarlar kod varsayılanlarını kullanmaya devam eder.";
    public static string TipAdvancedSearch = "Türkçe başlığa veya teknik değişken adına (ör. 'timeout', 'DoH', 'StallAllowance') göre ayarları süzer. Yalnızca eşleşen ayarlar ve bölümleri görünür.";
    public static string TipAdvancedClearSearch = "Arama kutusunu temizler ve tüm gelişmiş ayar bölümlerini tekrar gösterir.";
    public static string TipAdvancedResetAll = "Bu profilde değiştirdiğiniz tüm gelişmiş ayarları tek seferde siler ve kod varsayılan değerlerine geri döndürür.";

    public static string TipWebsiteScopeSubdomains = "Yazılan alan adını ve tüm alt alan adlarını kapsar. Örneğin 'google.com' eklerseniz 'www.google.com', 'mail.google.com' ve 'gemini.google.com' da aynı kurala uyar.";
    public static string TipWebsiteScopeExact = "Yalnızca tam yazdığınız ana bilgisayar adını eşleştirir. Örneğin 'google.com' eklerseniz 'mail.google.com' veya 'docs.google.com' bu kuraldan etkilenmez.";
    public static string TipWebsiteRemoveButton = "Bu web sitesi kuralını listeden kaldırır. Tor bağlıysa değişiklik yeniden bağlanmadan anında uygulanır ve etkilenen açık bağlantılar kapatılır.";
    public static string TipListWindowActiveToggle = "Şu an açık olan bu filtre listesinin (ör. Tünel kara listesi) etkin olup olmadığını değiştirir. Kapattığınızda listedeki kayıtlar silinmez, yalnızca uygulanmaz.";
    public static string TipListTabPrograms = "Tam .exe dosya yoluna göre eşleşen program kurallarını gösterir. Örneğin iki farklı klasörde aynı adlı exe varsa yalnızca eklediğiniz kopya etkilenir.";
    public static string TipListTabWebsites = "Alan adı, IP adresi veya URL kurallarını gösterir. Tor bağlıyken kurallar DomainRouter üzerinden yeniden bağlanmadan canlı olarak uygulanır.";
    public static string TipListProgramSearch = "Aşağıdaki açık programlar listesini ada veya tam dosya yoluna göre süzer (ör. 'chrome' veya 'Steam').";
    public static string TipListProgramRefresh = "Bilgisayarda şu an çalışan programların listesini yeniden tarar. Yeni açtığınız bir uygulamayı listede görmek için kullanın.";
    public static string TipListProgramBrowse = "Şu an çalışmayan bir uygulamanın .exe dosyasını diskten seçip bu listeye eklemenizi sağlar.";
    public static string TipWebsiteDomainInput = "Alan adı (ör. 'example.com'), IP (ör. '1.2.3.4') veya tam adres (ör. 'https://gemini.google.com/app') yazıp Enter'a basın. Tam URL yapıştırıldığında alan adı otomatik ayıklanır; .onion ve .exit adresleri tünel kara listesine eklenemez.";
    public static string TipWebsiteScopeCombo = "Kuralın yalnızca yazılan tam adresi mi yoksa alt alan adlarını (subdomain) da mı kapsayacağını belirler. IP adreslerinde kapsam otomatik olarak tam eşleşmedir.";
    public static string TipWebsiteAddButton = "Girilen alan adını veya IP'yi seçili kapsamla bu listeye ekler. Liste kapalı ve boşsa ilk kural eklendiğinde liste otomatik açılır.";
    public static string TipListWindowClose = "Bu düzenleme penceresini kapatır. Tüm ekleme, silme ve kapsam değişiklikleri anında kaydedildiği için ayrıca Kaydet düğmesi yoktur.";

    // ---- advanced [ShowInUI] tooltips ----
    public static string AdvTipVpnServiceRetryBackoffSeconds = "Ardışık başarısız bağlantı denemeleri arasında beklenecek saniye dizisi (varsayılan: 2, 5, 10, 20, 30). Sunucuya sürekli istek yollamamak için bekleme süresi her hatada listede bir ileri gider.";
    public static string AdvTipVpnServiceStageSwitchDelay = "Bir köprü adımı (ör. obfs4) başarısız olup sonraki adıma (ör. Snowflake) geçilmeden önce beklenecek kısa ara. Önceki sürecin port ve bağdaştırıcı temizliğini tamamlamasına fırsat verir.";
    public static string AdvTipVpnServiceMinStageRemainingSlice = "Mevcut köprü adımında yeni bir deneme başlatmak için en az kaç saniye kalması gerektiğini belirler. Kalan süre bundan kısaysa zaman kaybetmeden doğrudan sonraki adıma geçilir.";
    public static string AdvTipVpnServiceNewIdentityDelay = "'Yeni devre' düğmesine basılıp Tor'a SIGNAL NEWNYM gönderildikten sonra yeni çıkış IP'sinin sorgulanması öncesinde beklenecek süre. Çok düşük değerlerde eski devre IP'si dönebilir.";
    public static string AdvTipVpnServiceStallPollInterval = "Tor bağlanırken (bootstrap) veri akışının durup durmadığını kaç saniyede bir kontrol edeceğini belirler. Daha küçük değer takılmayı erken fark eder ama kontrol portu sorgusunu sıklaştırır.";
    public static string AdvTipVpnServiceStallByteThreshold = "Takılma denetiminde Tor'un 'ilerleme yapıyor' sayılması için son kontrolden beri en az kaç bayt okumuş olması gerektiğini belirtir. Örneğin 2048 B altındaki akışlar takılma olarak sayılır.";
    public static string AdvTipVpnServiceDefaultStallAllowance = "Doğrudan Tor veya obfs4 ile bağlanırken belirtilen eşik kadar veri gelmeden ne kadar beklenebileceği (varsayılan 30 sn). Aşıldığında takılan deneme kesilip yeniden başlatılır.";
    public static string AdvTipVpnServiceMeekStallAllowance = "meek köprüsü yavaş çalışabildiği için takılma denetiminde tanınan özel bekleme süresi (varsayılan 45 sn). Yavaş ağlarda çok düşürmek erken kopmaya yol açabilir.";
    public static string AdvTipVpnServiceSnowflakeStallAllowance = "Snowflake gönüllü eşleşmesi daha uzun sürdüğünden takılma denetiminde tanınan geniş bekleme süresi (varsayılan 90 sn). Sık sık %10-%25 arası kopma görüyorsanız artırın.";
    public static string AdvTipVpnServiceNetworkWaitPollInterval = "Bilgisayarda etkin bir ağ bağdaştırıcısı yokken (ör. Wi-Fi kapalıyken) ağın geri gelip gelmediğini yedek olarak kaç saniyede bir kontrol edeceğini belirler.";
    public static string AdvTipVpnServiceHealthCheckInterval = "Bağlantı kurulduktan sonra Tor devresinin hâlâ canlı olup olmadığını kontrol etme aralığı (varsayılan 15 sn). Düşük değer kopmayı hızlı yakalar, yüksek değer arka plan sorgusunu azaltır.";
    public static string AdvTipVpnServiceHealthFailuresBeforeGivingUp = "Tüneli sıfırdan yeniden başlatmadan önce üst üste kaç sağlık kontrolünün başarısız olması gerektiğini belirler. Geçici tek seferlik dalgalanmalarda bağlantının gereksiz kesilmesini önler.";
    public static string AdvTipVpnServiceRouteFailuresBeforeGivingUp = "Tek bir sağlık kontrolü aralığında sing-box içinde kaç 'no route to internet' hatası görülürse oturumun yeniden başlatılacağını belirler. Uyku/ağ değişimi sonrası kilitlenen rotayı kurtarır.";
    public static string AdvTipVpnServiceTunnelProbeUrls = "Tünel açıldıktan sonra gerçekten internete çıkabildiğini doğrulamak için doğrudan IP ile yoklanan HTTPS adresleri (varsayılan: https://9.9.9.9/, https://1.1.1.1/). DNS kullanmadan gerçek bağlantıyı test eder.";
    public static string AdvTipVpnServiceTunnelProbeAttempts = "Tünel doğrulama testinin 'tünelden ulaşılamadı' uyarısı vermeden önce kaç kez deneneceğini belirler. Yavaş Tor çıkışlarında artırılabilir.";
    public static string AdvTipVpnServiceTunnelProbeConnectTimeout = "Her bir tünel doğrulama isteğinde TCP/TLS el sıkışmasının tamamlanması için beklenecek azami süre (varsayılan 15 sn).";
    public static string AdvTipVpnServiceTunnelProbeRequestTimeout = "Tünel doğrulama HTTPS isteğinin yanıt alması için tanınan toplam süre (varsayılan 30 sn). Çok yavaş köprülerde yükseltilmesi yanlış uyarıları azaltır.";
    public static string AdvTipVpnServiceTunnelProbeRetryDelay = "Başarısız iki tünel doğrulama denemesi arasında beklenecek süre (varsayılan 4 sn). Tor devresinin oturmasına kısa bir fırsat tanır.";
    public static string AdvTipVpnServiceStatsPollInterval = "Durum sekmesindeki indirme/yükleme hız göstergesinin kaç milisaniyede bir güncelleneceğini belirler (varsayılan 1000 ms). Daha düşük değer daha akıcı grafik ama biraz daha sık kontrol sorgusu demektir.";
    public static string AdvTipVpnServiceStatsErrorDelay = "Trafik sayacı Tor'dan okunamadığında (ör. geçiş veya yoğunluk anında) bir sonraki okuma için beklenecek süre.";
    public static string AdvTipVpnServiceMaxConsecutivePreControlFailures = "Tor kontrol portu açılmadan önce oluşan yerel başlatma hatalarında yedek köprü adımına geçmeden önce kaç kez yerel yeniden deneme yapılacağını sınırlar.";
    public static string AdvTipVpnServiceShutdownCommandGateTimeout = "Uygulama kapanırken o anda süren bir Bağlan/Kes komutunun kilidi bırakması için beklenecek azami süre. Kapanışta tünelin askıda kalmamasını sağlar.";
    public static string AdvTipVpnServiceDiscoveryFastWindow = "tor.exe veya başlatıcı süreç açıldıktan sonra alt süreçlerin (ör. lyrebird.exe) sık aralıkla tarandığı ilk süre (varsayılan 5 sn). Alt süreçleri güvenlik duvarına gecikmeden tanıtır.";
    public static string AdvTipVpnServiceDiscoveryFastPollInterval = "Hızlı keşif penceresi sırasında yeni alt süreçlerin kaç milisaniyede bir aranacağını belirler (varsayılan 200 ms).";
    public static string AdvTipVpnServiceDiscoverySlowPollInterval = "İlk hızlı keşif penceresi bittikten sonra yeni alt süreç taramasının kaç milisaniyede bir sürdürüleceğini belirler (varsayılan 1000 ms).";
    public static string AdvTipNetworkWatcherSettleTime = "Wi-Fi değişimi veya IP yenilenmesi gibi ardışık ağ bildirimlerinden sonra bağlantıyı yeniden başlatmadan önce beklenecek durulma süresi (varsayılan 3 sn). Kısa dalgalanmalarda gereksiz kopmayı önler.";
    public static string AdvTipResilienceSyncMaxRetries = "Dosya kilidi veya geçici erişim çakışması gibi eşzamanlı işlemlerde ilk denemeden sonra yapılacak ek deneme sayısı (ör. antivirüs ayar dosyasını anlık kilitlediğinde).";
    public static string AdvTipResilienceSyncRetryDelay = "Eşzamanlı dosya yeniden denemeleri arasındaki ilk bekleme süresi (ms). Her sonraki denemede üstel olarak artar (100 ms, 200 ms, ...).";
    public static string AdvTipResilienceAsyncDefaultRetries = "Özel bir değer verilmemiş asenkron ağ veya sistem işlemlerinde hata sonrası yapılacak varsayılan ek deneme sayısı.";
    public static string AdvTipResilienceAsyncRetryDelay = "Asenkron yeniden denemeler arasındaki taban gecikme (ms); her hatada üstel artış ve küçük rastgele sapma uygulanır.";
    public static string AdvTipResilienceDefaultAttemptTimeout = "Özel süre belirtilmeyen tek bir asenkron işlem denemesinin iptal edilmeden önce bekleyeceği azami süre (varsayılan 15 sn).";
    public static string AdvTipResilienceDefaultTotalTimeout = "Tüm yeniden denemeler ve aradaki beklemeler dahil bir asenkron işlemin toplam süre sınırı (varsayılan 60 sn).";
    public static string AdvTipTorRunnerBootstrapPollInterval = "Tor kontrol olayları gecikirse veya kaçırılırsa bağlantı yüzdesinin (%0–100) yedek olarak kaç saniyede bir sorgulanacağını belirler.";
    public static string AdvTipTorRunnerEarlyBridgeFailureMaxProgress = "Yapılandırılmış tüm köprüler aynı anda başarısız olursa adımın erken sonlandırılacağı üst yüzde sınırı (5–10% yerel lyrebird bağlantısı, 15% uzak el sıkışma). Ölü köprüde sürenin boşa gitmesini önler.";
    public static string AdvTipTorRunnerControlPortTimeout = "tor.exe başlatıldıktan sonra yerel kontrol portunu açması için beklenecek azami süre (varsayılan 30 sn). Çok yavaş diskli veya yoğun bilgisayarlarda artırılabilir.";
    public static string AdvTipTorRunnerControlPortPollInterval = "tor.exe kontrol portunun açılıp açılmadığının kaç milisaniyede bir yoklanacağını belirler (varsayılan 100 ms).";
    public static string AdvTipTorControlClientCookiePollAttempts = "Tor'un 32 baytlık kontrol kimlik doğrulama dosyasını (control_auth_cookie) yazmasını beklerken yapılacak azami deneme sayısı.";
    public static string AdvTipTorControlClientCookiePollInterval = "Kontrol çerez dosyası yoklamaları ve çerez yenileme yarışı tekrarları arasındaki bekleme süresi (varsayılan 100 ms).";
    public static string AdvTipTorControlClientCommandTimeout = "Tor kontrol portuna gönderilen tek bir komutun (ör. GETINFO veya SIGNAL NEWNYM) yanıt vermesi için beklenecek azami süre.";
    public static string AdvTipTorControlClientReaderStopTimeout = "Kontrol bağlantısı kapanırken arka plandaki soket okuma döngüsünün düzgün sonlanması için beklenecek azami süre.";
    public static string AdvTipBridgeProviderCacheLifetime = "Tor Project'ten indirilen yerleşik köprü listesinin tekrar indirilmeden önce önbellekte ne kadar geçerli sayılacağını belirler.";
    public static string AdvTipBridgeProviderDirectPlanTimeout = "Köprüler kapalıyken doğrudan Tor ağına bağlanma adımına ayrılan zaman bütçesi. Yedek zincir kullanıldığında ilgili adım sınırını etkiler.";
    public static string AdvTipBridgeProviderRefreshConnectTimeout = "Yerleşik köprü listesi güncellenirken Tor Project sunucusuna TCP/TLS bağlanmak için beklenecek azami süre.";
    public static string AdvTipBridgeProviderRefreshRequestTimeout = "Yerleşik köprü listesi yenileme isteğinin tamamlanması için tanınan yanıt zaman aşımı.";
    public static string AdvTipBridgeNameResolverMaxConcurrentLookups = "Tor başlamadan önce köprü alan adları şifreli DoH ile çözülürken aynı anda en fazla kaç sorgu gönderileceğini sınırlar.";
    public static string AdvTipSessionEndpointsOnionMapRange = "Tor'un .onion ve .exit adreslerine tünel içinde atadığı sanal IPv4 bloğu (varsayılan 198.18.0.0/15). Yerel ağınız veya başka bir VPN bu bloğu kullanıyorsa çakışmayan bir özel aralık yazın.";
    public static string AdvTipSingBoxRunnerAdapterGoneTimeout = "Yeniden bağlanırken önceki sanal Wintun bağdaştırıcısının Windows'tan silinmesi için beklenecek azami süre. Süre dolarsa uygulama otomatik olarak farklı bir bağdaştırıcı adına geçer.";
    public static string AdvTipSingBoxRunnerAdapterUpTimeout = "sing-box.exe başlatıldıktan sonra sanal Wintun bağdaştırıcısının IPv4 adresini alıp etkinleşmesi için beklenecek azami süre (varsayılan 30 sn).";
    public static string AdvTipSingBoxRunnerAdapterPollInterval = "Wintun bağdaştırıcısının hazır olup olmadığının kaç milisaniyede bir kontrol edileceğini belirler (varsayılan 250 ms).";
    public static string AdvTipSingBoxRunnerAdapterAddressSettleDelay = "Wintun bağdaştırıcısı göründükten sonra beklenmedik kapanış izleme açılmadan önce verilen kısa oturma süresi (varsayılan 500 ms).";
    public static string AdvTipSingBoxRunnerMaxRecoveryAttempts = "Alt ağ çakışması, IPv6 hatası, takılı bağdaştırıcı adı veya bozuk PATH sing-box sürümü algılandığında yapılacak en fazla otomatik kurtarma denemesi sayısı.";
    public static string AdvTipSingBoxConfigBuilderTunIpv4 = "Sanal Wintun bağdaştırıcısına atanan tercih edilen IPv4 CIDR adresi (varsayılan 172.19.0.1/30). Yerel ağınızla çakışırsa sing-box başlatılırken otomatik başka aralık seçilir.";
    public static string AdvTipSingBoxConfigBuilderTunIpv6 = "Sanal Wintun bağdaştırıcısına atanan tercih edilen IPv6 ULA CIDR adresi (varsayılan fdfe:dcba:9876::1/126). IPv6 kullanılabilen ağlarda devreye girer.";
    public static string AdvTipSingBoxConfigBuilderLogLevel = "sing-box.exe'nin günlük dosyasına ne kadar ayrıntılı kayıt yazacağını belirler (trace, debug, info, warn, error, fatal, panic). Sorun giderirken debug, normal kullanımda warn uygundur.";
    public static string AdvTipSingBoxConfigBuilderPrivateRanges = "'Yerel ağa izin ver' açıkken tünel dışına çıkarılan özel ve yerel ağ CIDR blokları (ör. 192.168.0.0/16, 10.0.0.0/8). Özel şirket alt ağlarınızı buraya ekleyebilirsiniz.";
    public static string AdvTipEncryptedDnsDefaultResolvers = "Tor başlamadan önce köprü adreslerini şifreli DoH (RFC 8484) ile çözmek için sırayla denenecek sayısal IP adresleri (varsayılan: Quad9 ve Cloudflare). Düz metin DNS sızıntısını önlemek için alan adı değil yalnızca IP girin.";
    public static string AdvTipEncryptedDnsTimeout = "Tek bir şifreli DoH DNS sorgusu için beklenecek HTTP yanıt süresi (varsayılan 10 sn).";
    public static string AdvTipEncryptedDnsQueryRetryCount = "Geçici DoH hatasında başka sunucuya geçmeden önce aynı DoH sunucusunda yapılacak ek deneme sayısı (0 = yeniden deneme yok).";
    public static string AdvTipEncryptedDnsTotalTimeout = "Tek bir DoH sunucusunda tüm yeniden denemeler dahil harcanabilecek toplam süre bütçesi (varsayılan 21 sn).";
    public static string AdvTipEncryptedDnsConnectTimeout = "Bir DoH sunucusuna TCP bağlantısı kurulurken beklenecek süre (varsayılan 3 sn). Erişilemeyen sunucu hızlıca atlanıp bir sonrakine geçilir.";
    public static string AdvTipEncryptedDnsUnhealthyResolverCooldown = "Zaman aşımına uğrayan bir DoH sunucusunun listede geri sıraya atılıp kaç saniye boyunca öncelikli denenmeyeceğini belirler (varsayılan 120 sn).";
    public static string AdvTipEncryptedDnsMaxCnameDepth = "Bir alan adı çözülürken art arda takip edilecek en fazla CNAME yönlendirme sayısı (ör. a.com -> b.com -> c.com). Döngüleri önlemek için sınırlanır.";
    public static string AdvTipNetworkProbeAdapterGonePollInterval = "Önceki Wintun bağdaştırıcısının sistemden kaldırılıp kaldırılmadığının kaç milisaniyede bir kontrol edildiğini belirler (varsayılan 500 ms).";
    public static string AdvTipWfpSessionTransactionTimeout = "Windows Güvenlik Duvarı (WFP) kilitli işlem oturumunu açarken beklenecek azami süre. Başka bir güvenlik yazılımı WFP'yi yoğun kullanıyorsa artırılabilir.";
    public static string AdvTipExitIpCheckerConnectTimeout = "Bağlandıktan sonra Tor üzerinden çıkış IP'sini sorgularken (check.torproject.org, icanhazip vb.) SOCKS5 bağlantı zaman aşımı.";
    public static string AdvTipExitIpCheckerRequestTimeout = "Çıkış IP doğrulama sunucularının yanıt vermesi için beklenecek azami süre. Yavaş Tor çıkışlarında 'Bilinmiyor' görmeyi azaltmak için artırılabilir.";
    public static string AdvTipChildProcessGracefulStopTimeout = "tor.exe gibi yardımcı süreçlere SIGNAL HALT gibi nazik kapanış komutu gönderildikten sonra kendi kendine kapanması için tanınan süre.";
    public static string AdvTipChildProcessKillAttemptTimeout = "Nazik kapanışa yanıt vermeyen bir yardımcı süreç ağacını zorla sonlandırırken tek deneme için beklenecek süre.";
    public static string AdvTipChildProcessKillTotalTimeout = "Bir yardımcı süreç ağacını zorla sonlandırmak için tüm yeniden denemelerle birlikte harcanacak toplam süre.";
    public static string AdvTipChildProcessJobTerminateTimeout = "Son çare olarak Windows Job nesnesi kapatılırken alt süreçlerin tamamen sonlanması için beklenecek süre.";
    public static string AdvTipChildProcessRegistryLeftoverKillTimeout = "Önceki oturumdan artakalmış (children.json içinde kayıtlı) yardımcı süreç sonlandırılırken her süreç için beklenecek azami süre.";
    public static string AdvTipBinariesVersionProbeTimeout = "Sistem PATH'inde bulunan tor.exe veya sing-box.exe gibi araçların sürüm bilgisini sorarken beklenecek süre. Yanıt vermezse gömülü kopya kullanılır.";
    public static string AdvTipLoggerMaxInMemory = "Günlük sekmesinde (bellekte) aynı anda tutulacak en fazla satır sayısı. Sınır dolunca en eski satırlar ekrandan düşer; diskteki günlük dosyası etkilenmez.";
    public static string AdvTipLoggerMaxFileBytes = "Günlük dosyası bu boyuta (bayt) ulaştığında döndürülüp yeni dosya açılır. Diskte kontrolsüz büyümesini önler.";
    public static string AdvTipLoggerRepeatsBeforeCollapsing = "Aynı günlük satırı arka arkaya bu sayı kadar tekrarlandığında sonraki tekrarlar tek tek yazılmak yerine özetlenerek sıkıştırılır.";
    public static string AdvTipLoggerRepeatSummaryInterval = "Sıkıştırılan tekrarlayan günlük satırlarının kaç saniyede bir sayaç özeti olarak günlüğe yazılacağını belirler.";
    public static string AdvTipAppExitShutdownTimeout = "Program kapatılırken Tor, sing-box ve güvenlik duvarı kurallarının temiz biçimde kaldırılması için beklenecek azami süre.";
    public static string AdvTipDomainRouterSniffFirstByteTimeout = "Bir TCP bağlantısında alan adını (TLS SNI veya HTTP Host) okumak için istemciden ilk baytın gelmesi için beklenecek süre. Çok düşük olursa web sitesi kuralları bazı yavaş istemcilerde kaçabilir.";
    public static string AdvTipDomainRouterSniffRecordCompletionTimeout = "TLS ClientHello veya HTTP başlığı birden fazla pakete bölünmüşse geri kalan parçaların tamamlanması için beklenecek süre (varsayılan 250 ms).";
    public static string AdvTipDomainRouterDnsQueryTimeout = "DomainRouter üzerinden yönlendirilen tek bir DNS-over-HTTPS (DoH) sorgusu için beklenecek zaman aşımı (varsayılan 10 sn).";
    public static string AdvTipExtensionBridgeServerPreferredPort = "Chrome eklentisinin uygulamayla konuştuğu yerel (127.0.0.1) port. 0 = kurulum başına rastgele port üretip token ile birlikte saklar (web sitelerinin sabit port taramasını engellemek için önerilir).";

    // ---- log tab ----
    public static string LogCopy = "Kopyala";
    public static string LogClear = "Temizle";
    public static string LogOpenFolder = "Klasörü aç";
    public static string LogAutoScroll = "Otomatik kaydır";

    // ---- tray ----
    public static string TrayShow = "Aç";
    public static string TrayConnect = "Bağlan";
    public static string TrayDisconnect = "Bağlantıyı kes";
    public static string TrayExit = "Çık";
    public static string TrayTipConnected = "Tor VPN: bağlı";
    public static string TrayTipDisconnected = "Tor VPN: bağlı değil";

    // ---- messages ----
    public static string ErrorTitle = "Bir sorun çıktı";
    public static string ErrorAlreadyRunning = "Tor VPN for Windows zaten çalışıyor.";
    public static string ErrorNeedsAdmin =
        "Bu program ağ bağdaştırıcısını oluşturmak için yönetici yetkisine ihtiyaç duyar.";
    public static string ConfirmQuitTitle = "Çık";
    public static string ConfirmQuitWhileConnected =
        "Tünel açık. Çıkmak bağlantıyı kesecek. Devam edilsin mi?";
}
