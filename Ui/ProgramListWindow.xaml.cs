using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Modal editor for a single program list. Executables are added from currently running processes
/// or via file selection and persisted as canonical filesystem paths so rules match unambiguously.
/// </summary>
public partial class ProgramListWindow : Window
{
    const bool IsLogEnabled = true;

    readonly List<string> EntryPaths;
    readonly HashSet<string> ListedIdentities = new(StringComparer.OrdinalIgnoreCase);
    readonly ObservableCollection<ProgramRow> ListedRows = [];
    readonly ObservableCollection<ProgramRow> RunningRows = [];
    IReadOnlyList<RunningProgram> AllRunningPrograms = [];
    bool IsLoadingRunning;

    /// <summary>Initializes the modal window with a working copy of <paramref name="entries"/>.</summary>
    /// <param name="title">Window and section title.</param>
    /// <param name="description">Explanatory text describing how this list affects traffic.</param>
    /// <param name="entries">Initial list of executable paths.</param>
    public ProgramListWindow(string title, string description, IEnumerable<string> entries)
    {
        InitializeComponent();

        EntryPaths = entries.ToList();

        Title = title;
        TitleText.Text = title;
        DescriptionText.Text = description;
        MatchNoteText.Text = Strings.ListWindowMatchNote;
        ListedHeader.Text = Strings.ListWindowListed;
        RunningHeader.Text = Strings.ListWindowRunning;
        SearchLabel.Text = Strings.ListWindowSearch;
        RefreshButton.Content = Strings.ListWindowRefresh;
        BrowseButton.Content = Strings.ListWindowBrowse;
        CloseButton.Content = Strings.ListWindowClose;
        ListedEmpty.Text = Strings.ListWindowEmpty;

        ListedBox.ItemsSource = ListedRows;
        RunningBox.ItemsSource = RunningRows;

        RebuildListed();

        Loaded += OnWindowLoaded;
        SourceInitialized += (_, _) => WindowChromeHelper.UseDarkTitleBar(this);
    }

    /// <summary>Whether the user added or removed at least one entry during this session.</summary>
    public bool Changed { get; private set; }

    /// <summary>Current normalized executable paths stored in this editor.</summary>
    public IReadOnlyList<string> Entries => EntryPaths;

    #region List Management

    void RebuildListed()
    {
        ListedRows.Clear();
        ListedIdentities.Clear();

        foreach (string path in EntryPaths)
        {
            ListedIdentities.Add(path);
            IReadOnlyList<string> resolvedTargets = ExecutablePaths.ResolveInstalledTargets(path);
            foreach (string resolved in resolvedTargets)
            {
                ListedIdentities.Add(resolved);
            }

            string displayTarget = resolvedTargets.Count > 0 ? resolvedTargets[0] : path;
            bool exists = resolvedTargets.Count > 0 || File.Exists(path);

            ListedRows.Add(new ProgramRow(
                path,
                RunningPrograms.DisplayNameOf(displayTarget),
                ProgramIcons.For(displayTarget),
                exists ? null : Strings.ListWindowFileMissing,
                Strings.ListWindowRemove,
                actionEnabled: true,
                isListed: true));
        }

        ListedCount.Text = EntryPaths.Count == 0
            ? string.Empty
            : string.Format(CultureInfo.CurrentCulture, Strings.ListCountFormat, EntryPaths.Count);

        ListedEmpty.Visibility = EntryPaths.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        ApplySearch();
    }

    async Task RefreshRunningAsync()
    {
        if (IsLoadingRunning)
        {
            return;
        }

        IsLoadingRunning = true;
        RefreshButton.IsEnabled = false;
        RunningEmpty.Text = Strings.ListWindowLoading;
        RunningEmpty.Visibility = Visibility.Visible;

        try
        {
            AllRunningPrograms = await Task.Run(RunningPrograms.Enumerate);
        }
        catch (Exception exception)
        {
            Log("Listing the running programs failed", exception, isRun: IsLogEnabled);
            AllRunningPrograms = [];
        }
        finally
        {
            IsLoadingRunning = false;
            RefreshButton.IsEnabled = true;
        }

        ApplySearch();
    }

    void ApplySearch()
    {
        if (IsLoadingRunning)
        {
            return;
        }

        string query = SearchBox.Text.Trim();
        RunningRows.Clear();

        foreach (RunningProgram program in AllRunningPrograms)
        {
            if (query.Length > 0 &&
                !program.Name.Contains(query, StringComparison.CurrentCultureIgnoreCase) &&
                !program.Path.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool listed = IsListed(program.Path);

            RunningRows.Add(new ProgramRow(
                program.Path,
                program.Name,
                ProgramIcons.For(program.Path),
                note: null,
                listed ? Strings.ListWindowAlreadyListed : Strings.ListWindowAdd,
                actionEnabled: !listed,
                isListed: false));
        }

        RunningEmpty.Text = Strings.ListWindowNoMatch;
        RunningEmpty.Visibility = RunningRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    bool IsListed(string path) =>
        ListedIdentities.Contains(path) ||
        (ExecutablePaths.Canonicalize(path) is string resolved && ListedIdentities.Contains(resolved));

    void Add(string path)
    {
        string? normalized = ExecutablePaths.NormalizeForList(path);

        if (normalized is null)
        {
            MessageBox.Show(
                this,
                string.Format(CultureInfo.CurrentCulture, Strings.ListWindowCannotResolve, path),
                Title,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (IsListed(normalized))
        {
            return;
        }

        EntryPaths.Add(normalized);
        Changed = true;
        Log($"{Title}: added {normalized}", isRun: IsLogEnabled);
        RebuildListed();
    }

    void Remove(string path)
    {
        int removedCount = EntryPaths.RemoveAll(entry => entry.Equals(path, StringComparison.OrdinalIgnoreCase));

        if (removedCount == 0)
        {
            return;
        }

        Changed = true;
        Log($"{Title}: removed {path}", isRun: IsLogEnabled);
        RebuildListed();
    }

    #endregion

    #region Event Handlers

    async void OnWindowLoaded(object sender, RoutedEventArgs arguments) =>
        await RunSafelyAsync(_ => RefreshRunningAsync(), operationName: nameof(OnWindowLoaded));

    void OnRowActionClick(object sender, RoutedEventArgs arguments)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProgramRow row)
        {
            return;
        }

        if (row.IsListed)
        {
            Remove(row.Path);
        }
        else
        {
            Add(row.Path);
        }
    }

    void OnSearchChanged(object sender, TextChangedEventArgs arguments) => ApplySearch();

    async void OnRefreshClick(object sender, RoutedEventArgs arguments) =>
        await RunSafelyAsync(_ => RefreshRunningAsync(), operationName: nameof(OnRefreshClick));

    void OnBrowseClick(object sender, RoutedEventArgs arguments)
    {
        var dialog = new OpenFileDialog
        {
            Filter = Strings.ListWindowFileFilter,
            Multiselect = true,
            CheckFileExists = true,
            DereferenceLinks = true
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        foreach (string filePath in dialog.FileNames)
        {
            Add(filePath);
        }
    }

    void OnCloseClick(object sender, RoutedEventArgs arguments) => Close();

    #endregion

    /// <summary>WPF data-bound row model representing one entry in either the saved or running list.</summary>
    /// <param name="path">Executable path shown and added/removed on action click.</param>
    /// <param name="name">Friendly program display name.</param>
    /// <param name="icon">Cached executable icon, or <c>null</c>.</param>
    /// <param name="note">Optional warning note (for example when the executable file is missing).</param>
    /// <param name="actionText">Button caption shown on the row.</param>
    /// <param name="actionEnabled">Whether the row action button is clickable.</param>
    /// <param name="isListed">Whether this row belongs to the saved list rather than the running list.</param>
    public sealed class ProgramRow(
        string path,
        string name,
        ImageSource? icon,
        string? note,
        string actionText,
        bool actionEnabled,
        bool isListed)
    {
        /// <summary>Executable file path.</summary>
        public string Path { get; } = path;

        /// <summary>Friendly display name for the executable.</summary>
        public string Name { get; } = name;

        /// <summary>Cached shell icon for the executable, if available.</summary>
        public ImageSource? Icon { get; } = icon;

        /// <summary>Optional warning note rendered beneath the path.</summary>
        public string? Note { get; } = note;

        /// <summary>Visibility of <see cref="Note"/> in the row template.</summary>
        public Visibility NoteVisibility => Note is null ? Visibility.Collapsed : Visibility.Visible;

        /// <summary>Localized label of the row action button.</summary>
        public string ActionText { get; } = actionText;

        /// <summary>Whether the row action button is currently enabled.</summary>
        public bool ActionEnabled { get; } = actionEnabled;

        /// <summary><c>true</c> for entries already in the saved list; <c>false</c> for running candidates.</summary>
        public bool IsListed { get; } = isListed;
    }
}
