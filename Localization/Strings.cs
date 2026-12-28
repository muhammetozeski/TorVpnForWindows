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
        "Güvenlik duvarı gibi çalışır, Tor bağlı olsa da olmasa da geçerlidir. Beyaz liste açıkken yalnızca listedeki programlar internete çıkabilir. Kara liste açıkken listedeki programlar internete hiç çıkamaz. İkisi aynı anda açık olamaz.";
    public static string SettingTunnelLists = "Tünel";
    public static string SettingTunnelListsHint =
        "Beyaz liste açıkken yalnızca listedeki programlar Tor'dan geçer, diğerleri normal bağlantıdan çıkar. Kara liste açıkken listedeki programlar normal bağlantıdan çıkar, diğerleri Tor'dan geçer. İkisi aynı anda açık olamaz.";
    public static string ListWhite = "Beyaz liste";
    public static string ListBlack = "Kara liste";
    public static string ListEdit = "Düzenle";
    public static string ListCountFormat = "{0} program";
    public static string ListCountNone = "Program yok";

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

    // ---- website filters & chrome extension ----
    public static string SettingWebsiteFilters = "Web sitesi filtreleri";
    public static string SettingWebsiteFiltersHint = "Seçilen alan adlarını Tor dışından doğrudan çıkar, Tor'da sabitle veya engelle. Değişiklikler bağlantıyı koparmadan anında uygulanır.";
    public static string WebsiteStateActive = "Filtreleme etkin";
    public static string WebsiteStatePassive = "Filtreleme pasif";
    public static string WebsiteCountNone = "Kural yok";
    public static string WebsiteCountFormat = "{0} kural";
    public static string WebsiteResetEnabled = "Filtreleme anahtarını varsayılana sıfırla";
    public static string WebsiteResetRules = "Tüm web sitesi kurallarını temizle";
    public static string WebsiteExtensionButton = "Chrome eklentisi";
    public static string WebsiteExtensionHint = "Yol panoya kopyalanır ve klasör açılır.";
    public static string WebsiteExtensionPathCopied = "Chrome eklenti klasörü panoya kopyalandı: {0}";
    public static string WebsiteWindowTitle = "Web sitesi filtreleri";
    public static string WebsiteWindowHint = "Alan adlarını, alt alan adı kapsamını ve Chrome eklentisi tıklama davranışını buradan yönetin.";
    public static string WebsiteDefaultAction = "Listede olmayan siteler";
    public static string WebsiteChromeAddAction = "Chrome tıklaması kural eylemi";
    public static string WebsiteChromeAddScope = "Chrome tıklaması alan adı kapsamı";
    public static string WebsiteActionDirect = "Doğrudan (VPN istisnası)";
    public static string WebsiteActionTor = "Tor tüneli";
    public static string WebsiteActionBlock = "Engelle";
    public static string WebsiteScopeSubdomains = "Alt alan adları dahil";
    public static string WebsiteScopeExact = "Yalnızca tam adres";
    public static string WebsiteAddScopeSiteHost = "Site adresi (www hariç)";
    public static string WebsiteAddScopeRegistrable = "Kök alan adı";
    public static string WebsiteAddScopeExact = "Tam adres";
    public static string WebsiteRulesHeader = "KAYITLI KURALLAR";
    public static string WebsiteRulesEmpty = "Henüz kayıtlı web sitesi kuralı yok. Yukarıdan ekleyin veya Chrome eklentisine tıklayın.";
    public static string WebsiteRecentHeader = "SON ALAN ADLARI (BELLEKTE)";
    public static string WebsiteRecentEmpty = "Henüz gözlenen alan adı yok.";
    public static string WebsiteInvalidDomain = "Geçerli bir alan adı, IP veya HTTP/HTTPS adresi girin: {0}";
    public static string ExtensionReadOnlyProfile = "Varsayılan profil salt okunurdur. Değişiklik için düzenlenebilir bir profil seçin.";
    public static string ExtensionMenuEnabled = "Web sitesi filtreleme etkin";
    public static string ExtensionTooltipDefault = "Tor VPN: Site listede değil (eklemek için tıkla)";
    public static string ExtensionTooltipDisabled = "Tor VPN: Web sitesi filtreleme pasif";
    public static string ExtensionTooltipDirect = "Tor VPN: Doğrudan bağlantı / VPN istisnası (çıkarmak için tıkla)";
    public static string ExtensionTooltipTorRule = "Tor VPN: Tor tünelinde sabitli (çıkarmak için tıkla)";
    public static string ExtensionTooltipBlock = "Tor VPN: Engellenen site (çıkarmak için tıkla)";

    // ---- advanced settings (DomainRouter & ExtensionBridgeServer) ----
    public static string AdvDomainRouterSniffFirstByteTimeout = "Alan adı ilk bayt bekleme süresi";
    public static string AdvDomainRouterSniffRecordCompletionTimeout = "Parçalı TLS/HTTP okuma zaman aşımı";
    public static string AdvDomainRouterDnsQueryTimeout = "Alan adı yönlendirici DNS zaman aşımı";
    public static string AdvDomainRouterRecentDomainsCapacity = "Bellekte tutulacak son alan adı sayısı";
    public static string AdvExtensionBridgeServerPreferredPort = "Chrome eklentisi yerel bağlantı portu";
}
