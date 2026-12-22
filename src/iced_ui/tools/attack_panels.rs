//! The Intruder side panels: payloads, resource pool and settings, with the
//! dialogs each opens (from `PayloadSet`, `PayloadProcessor`, `OptionsPanel`
//! and `ResourcePoolPanel`). One set of views serves an attack tab and the
//! panes at the side of an attack's own results window; `Host` says which.

use crate::{Message as M, View, widgets::*};
use kibo::core::resource_pool::{DelayMode, ResourcePool};
use kibo::intruder::intruder_tool::PoolChoice;
use kibo::intruder::list_choices::{self, ListChoice};
use kibo::intruder::options_panel::OptionsPanel;
use kibo::intruder::payload_processor::PayloadProcessor;
use kibo::intruder::payload_rules::{CASES, DECODINGS, ENCODINGS, HASHES, RAW_MODES};
use kibo::intruder::payload_set::PayloadSet;
use kibo::intruder::payloads_panel::PayloadsPanel;
use kibo::intruder::response_grep::ExtractRule;
use kibo::intruder::sqli::sql_catalogue::SqlCatalogue;

use iced::{
    Fill,
    alignment::Vertical,
    widget::{column, *},
};

/// Where a panel stands: the active attack tab, or one attack's results window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    Tab,
    Window(iced::window::Id),
}

// ---------------------------------------------------------------- events

/// Edits to the active payload set's generator, the way the reference's
/// payload configuration controls change them.
#[derive(Debug, Clone)]
pub enum PayEdit {
    /// Choose which payload set (payload position) is on screen.
    ChooseSet(usize),
    /// Open or close the payload set list.
    SetMenu(bool),
    /// Open or close the payload type list.
    TypeMenu(bool),
    /// Choose the generator type of the active set, by its position in the list.
    Type(usize),
    SimpleEntry(String),
    SimpleAdd,
    SimpleRemove,
    SimpleClear,
    SimpleDedupe,
    /// Request pasting clipboard lines into the simple list.
    SimplePasteRequest,
    /// Clipboard lines pasted into the list.
    SimplePaste(String),
    /// Open the file dialog for a payload list.
    SimpleLoad,
    /// Lines read from a selected payload file on the worker pool (or an explicit read error).
    SimpleLoaded(Result<Vec<String>, String>),
    /// Pick a row of the simple list, for Remove.
    SelectItem(Option<usize>),
    /// Add a built-in or custom list's payloads, by its row in the chooser.
    SimpleFromList(usize),
    /// Open or close the "Add from list..." dropdown.
    FromListMenu(bool),
    /// Collapse or expand one of the three Payloads sections (0 config, 1 processing, 2 encoding).
    ToggleFold(u8),
    RuntimePick,
    /// Runtime file inspected off the UI thread.
    RuntimeLoaded(kibo::intruder::runtime_file_generator::RuntimeFileGenerator),
    NumbersFrom(String),
    NumbersTo(String),
    NumbersStep(String),
    NumbersRandom(bool),
    NumbersHex(bool),
    DatesFrom(String),
    DatesTo(String),
    DatesStep(String),
    DatesUnit(usize),
    UnitMenu(bool),
    DatesPattern(String),
    BruteCharset(String),
    BruteMin(String),
    BruteMax(String),
    NullIndefinite(bool),
    NullCount(String),
    SubstSelect(Option<usize>),
    SubstDialogOpen(Option<usize>),
    SubstField(SubstField),
    SubstRemove,
    SubstClear,
    SubstOk,
    SubstCancel,
    Case(usize, bool),
    IteratorPosition(usize),
    IteratorMenu(bool),
    IteratorSeparator(String),
    BlocksBase(String),
    BlocksMin(String),
    BlocksMax(String),
    BlocksStep(String),
    FrobberFromString(bool),
    FrobberLiteral(String),
    BitFromString(bool),
    BitLiteral(String),
    BitHex(bool),
    BitToggle(usize, bool),
    /// Select a processing rule, toggle one, or switch them all at once.
    RuleSelect(Option<usize>),
    RuleToggle(usize, bool),
    RuleToggleAll,
    Encoding(bool),
    UrlChars(String),
}

#[derive(Debug, Clone)]
pub enum SubstField {
    From(String),
    To(String),
}

/// Processing rule table actions and the add/edit dialog's events.
#[derive(Debug, Clone)]
pub enum RuleEvent {
    Add,
    Edit,
    Remove,
    Up,
    Down,
    /// The add/edit dialog: toggle the rule-type dropdown or pick a kind.
    KindMenu(bool),
    Kind(usize),
    DialogField(RuleField),
    DialogOk,
    DialogCancel,
}

#[derive(Debug, Clone)]
pub enum RuleField {
    Prefix(String),
    Suffix(String),
    MatchRegex(String),
    ReplaceWith(String),
    From(String),
    Length(String),
    RevFrom(String),
    RevLength(String),
    SkipRegex(String),
    BasePlaceholder(String),
    CollabRegex(String),
    Case(usize),
    Encode(usize),
    Decode(usize),
    Hash(usize),
    Raw(usize),
    Location(bool),
}

/// The state of one payload processing rule add/edit dialog.
/// Each rule kind keeps its own fields so switching kinds never leaks values.
#[derive(Debug, Clone)]
pub struct RuleDraft {
    /// The rule being edited, or none when adding.
    pub editing: Option<usize>,
    pub kind: Option<usize>,
    pub kind_menu_open: bool,
    pub prefix: String,
    pub suffix: String,
    pub match_regex: String,
    pub replace_with: String,
    pub from: String,
    pub length: String,
    pub rfrom: String,
    pub rlength: String,
    pub skip_regex: String,
    pub base_placeholder: String,
    pub collab_regex: String,
    pub case: usize,
    pub encode: usize,
    pub decode: usize,
    pub hash: usize,
    pub raw: usize,
    pub location: bool,
}

impl Default for RuleDraft {
    fn default() -> Self {
        Self {
            editing: None,
            kind: None,
            kind_menu_open: false,
            prefix: String::new(),
            suffix: String::new(),
            match_regex: String::new(),
            replace_with: String::new(),
            from: "0".to_owned(),
            length: "0".to_owned(),
            rfrom: "0".to_owned(),
            rlength: "0".to_owned(),
            skip_regex: String::new(),
            base_placeholder: "{base}".to_owned(),
            collab_regex: "\\{domain\\}".to_owned(),
            case: 0,
            encode: 0,
            decode: 0,
            hash: 0,
            raw: 0,
            location: true,
        }
    }
}

/// Grep - Extract add/edit dialog and table actions.
#[derive(Debug, Clone)]
pub enum ExtractEvent {
    Add,
    Edit,
    EditRow(usize),
    Remove,
    Up,
    Down,
    Duplicate,
    Clear,
    Select(Option<usize>),
    Field(ExtractField),
    Ok,
    Cancel,
}

#[derive(Debug, Clone)]
pub enum ExtractField {
    Name(String),
    Start(String),
    End(String),
    Regex(String),
    Case(bool),
    NoHeaders(bool),
}

/// The state of one extract grep add/edit dialog.
#[derive(Debug, Clone, Default)]
pub struct ExtractDraft {
    pub editing: Option<usize>,
    pub name: String,
    pub start: String,
    pub end: String,
    pub regex: String,
    pub case: bool,
    pub no_headers: bool,
}

/// One expression list: auto-pause's own, or grep - match's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListTarget {
    Pause,
    Match,
}

#[derive(Debug, Clone)]
pub enum ListEvent {
    Entry(String),
    Add,
    PasteRequest,
    Paste(String),
    Select(Option<usize>),
    Remove,
    Clear,
    Load,
    /// Expression lines read off the UI thread from a selected file.
    Loaded(Result<Vec<String>, String>),
}

#[derive(Debug, Clone)]
pub enum PoolEvent {
    UseExisting(bool),
    Choose(String),
    NewName(String),
    NewLimit(bool),
    NewConcurrent(String),
    NewDelay(bool),
    NewDelayMs(String),
    NewDelayMode(DelayMode),
    NewIncrementMs(String),
    NewThrottle(bool),
    NewThrottle429(bool),
    NewThrottle503(bool),
    NewThrottleOtherToggle(bool),
    NewThrottleOther(String),
}

/// Each section in Attack Settings has its own legacy restore-defaults mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionsSection {
    Save,
    Headers,
    Errors,
    Results,
    AutoPause,
    GrepMatch,
    GrepExtract,
    GrepPayloads,
    Redirects,
    H1Reuse,
    H2Version,
}

/// Edits to the attack settings pane, one per control the reference lays out.
#[derive(Debug, Clone)]
pub enum SettingsEdit {
    SaveToProject(bool),
    UpdateLength(bool),
    ConnectionHeader(bool),
    Retries(String),
    RetryPause(String),
    StoreRequests(bool),
    StoreResponses(bool),
    StoreFullPayloads(bool),
    Baseline(bool),
    Dos(bool),
    AutoPause(bool),
    PauseMissing(bool),
    PauseRegex(bool),
    PauseCase(bool),
    FlagMatches(bool),
    MatchRegex(bool),
    MatchCase(bool),
    MatchNoHeaders(bool),
    ExtractOn(bool),
    ExtractMax(String),
    PayloadGrep(bool),
    PayloadCase(bool),
    PayloadNoHeaders(bool),
    PayloadPreEncoded(bool),
    /// Which redirections are followed: 0 never, 1 on-site, 2 in-scope, 3 always.
    Redirect(usize),
    RedirectCookies(bool),
    H1Override(bool),
    H1Reuse(bool),
    H2Override(bool),
    H2Default(bool),
    ResetSection(OptionsSection),
}

// ---------------------------------------------------------------- routing

use super::attack_results::Event as RunEvent;
use super::intruder::Event as TabEvent;

fn tab(event: TabEvent) -> M {
    M::Tool(super::Event::Review(event))
}

fn pay(host: Host, edit: PayEdit) -> M {
    match host {
        Host::Tab => tab(TabEvent::Pay(edit)),
        Host::Window(id) => M::AttackRun(id, RunEvent::Pay(edit)),
    }
}

fn rules(host: Host, event: RuleEvent) -> M {
    match host {
        Host::Tab => tab(TabEvent::Rules(event)),
        Host::Window(id) => M::AttackRun(id, RunEvent::Rules(event)),
    }
}

fn extract(host: Host, event: ExtractEvent) -> M {
    match host {
        Host::Tab => tab(TabEvent::Extract(event)),
        Host::Window(id) => M::AttackRun(id, RunEvent::Extract(event)),
    }
}

fn list(host: Host, target: ListTarget, event: ListEvent) -> M {
    match host {
        Host::Tab => tab(TabEvent::List(target, event)),
        Host::Window(id) => M::AttackRun(id, RunEvent::List(target, event)),
    }
}

fn pool(host: Host, event: PoolEvent) -> M {
    match host {
        Host::Tab => tab(TabEvent::Pool(event)),
        Host::Window(id) => M::AttackRun(id, RunEvent::Pool(event)),
    }
}

fn settings(host: Host, edit: SettingsEdit) -> M {
    match host {
        Host::Tab => tab(TabEvent::Settings(edit)),
        Host::Window(id) => M::AttackRun(id, RunEvent::Settings(edit)),
    }
}

fn iterator_edit(host: Host, action: text_editor::Action) -> M {
    match host {
        Host::Tab => tab(TabEvent::IteratorEdit(action)),
        Host::Window(id) => M::AttackRun(id, RunEvent::IteratorEdit(action)),
    }
}

// ---------------------------------------------------------------- helpers

/// A caption and its control on one line, the control taking the rest of the row.
pub fn labelled<'a>(caption: &'static str, width: f32, control: impl Into<View<'a>>) -> View<'a> {
    row![label(caption).width(width), control.into()]
        .align_y(Vertical::Center)
        .spacing(6)
        .into()
}

/// A boxed line with the given text and, when it is a menu, the fold mark.
pub fn box_label(value: &str, arrow: bool) -> View<'static> {
    container(
        row![
            label(value.to_owned())
                .wrapping(text::Wrapping::None)
                .width(Fill),
            label(if arrow { "⌄" } else { "" })
        ]
        .align_y(Vertical::Center)
        .height(Fill)
        .padding([0, 6])
        .clip(true),
    )
    .style(box_style)
    .height(25)
    .width(Fill)
    .into()
}

fn box_style(theme: &iced::Theme) -> container::Style {
    use super::super::widgets as w;
    container::Style {
        background: Some(w::surface(theme, w::WHITE).into()),
        border: iced::Border::default()
            .width(1)
            .color(w::surface(theme, w::LINE))
            .rounded(3),
        ..Default::default()
    }
}

/// A framed area of a given height, as the reference draws its lists.
pub fn box_area<'a>(content: impl Into<View<'a>>, height: i32) -> View<'a> {
    container(content)
        .style(box_style)
        .height(height as f32)
        .width(Fill)
        .into()
}

/// A small button the width of the reference's button column.
fn small<'a>(name: &'static str, msg: M, width: f32) -> View<'a> {
    container(super::super::widgets::btn(name, msg))
        .width(width)
        .into()
}

/// A small button that disables cleanly when `msg` is `None`.
fn small_maybe<'a>(name: &'static str, msg: Option<M>, width: f32) -> View<'a> {
    container(super::super::widgets::btn(name, M::Ignore).on_press_maybe(msg))
        .width(width)
        .into()
}

/// A boxed value with its list of choices shown under it while open, as a
/// combo does. Open menus extend the column in place rather than overlaying
/// it, so they work the same inside a scrollable pane as out of one.
pub fn menu_box<'a>(
    names: &[String],
    selected: usize,
    open: bool,
    choose: impl Fn(usize) -> M + 'a + Copy,
    toggle: impl Fn(bool) -> M + 'a + Copy,
) -> View<'a> {
    let value = names.get(selected).cloned().unwrap_or_default();
    let mut body = column![
        super::super::widgets::control(
            box_label(&value, true),
            toggle(!open),
            super::super::widgets::CLEAR
        )
        .padding(0)
        .width(Fill)
    ]
    .width(Fill);
    if open {
        let mut list = column![].width(Fill);
        for (i, name) in names.iter().enumerate() {
            list = list.push(
                super::super::widgets::control(
                    container(
                        row![
                            label(if i == selected { "✓" } else { "" }).width(14),
                            label(name.clone()).wrapping(text::Wrapping::None)
                        ]
                        .padding([3, 7]),
                    ),
                    choose(i),
                    if i == selected {
                        super::super::widgets::SELECTED
                    } else {
                        super::super::widgets::WHITE
                    },
                )
                .width(Fill)
                .padding(0),
            );
        }
        body = body.push(
            container(box_area(
                scrollable(list),
                names.len().min(9) as i32 * 24 + 4,
            ))
            .padding([2, 0]),
        );
    }
    body.into()
}

// ---------------------------------------------------------------- payloads

/// Small view-only bits of state a panel holds: which list row is picked and
/// which menu or collapsible section is open. One per panel host.
#[derive(Debug, Clone, Default)]
pub struct PanelUi {
    pub set_menu_open: bool,
    pub type_menu_open: bool,
    pub unit_menu_open: bool,
    pub iterator_menu_open: bool,
    pub from_list_open: bool,
    pub attack_menu_open: bool,
    pub fold_config: bool,
    pub fold_processing: bool,
    pub fold_encoding: bool,
    pub pool_other_on: bool,
    pub list_selected: Option<usize>,
    pub subst_selected: Option<usize>,
    pub rule_selected: Option<usize>,
    pub extract_selected: Option<usize>,
    pub pause_selected: Option<usize>,
    pub match_selected: Option<usize>,
    pub pause_entry: String,
    pub match_entry: String,
}

/// The character substitution rule being added or edited.
#[derive(Debug, Clone, Default)]
pub struct SubstDraft {
    pub editing: Option<usize>,
    pub from: String,
    pub to: String,
}

/// Where a panel's dialogs stand for one host: its drafts.
#[derive(Debug, Clone, Default)]
pub struct PanelDialogs {
    pub rule: Option<RuleDraft>,
    pub extract: Option<ExtractDraft>,
    pub subst: Option<SubstDraft>,
}

/// The payloads pane: the payload position, the set in front and its collapsible sections.
pub fn payloads_view<'a>(
    host: Host,
    payloads: &'a PayloadsPanel,
    positions: usize,
    iterator: &'a text_editor::Content,
    ui: &'a PanelUi,
    custom_lists_dir: Option<&'a std::path::Path>,
) -> View<'a> {
    let mut body = column![].spacing(8).padding(11).width(Fill);
    let set_index = payloads.selected_set.min(payloads.sets.len() - 1);
    let set = &payloads.sets[set_index];
    // Payload position row: always rendered in a combo box frame, matching PayloadsPanel.
    let position: View = if positions == 0 {
        box_label("No payload positions configured", true)
    } else if payloads.active_set_count == 1 {
        box_label("All payload positions", true)
    } else {
        let names: Vec<String> = (1..=payloads.active_set_count)
            .map(|i| i.to_string())
            .collect();
        menu_box(
            &names,
            set_index,
            ui.set_menu_open,
            move |value| pay(host, PayEdit::ChooseSet(value)),
            move |open| pay(host, PayEdit::SetMenu(open)),
        )
    };
    body = body.push(labelled("Payload position:", 109., position));
    let payload_count = set
        .count()
        .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    body = body.push(labelled("Payload type:", 109., {
        let names: Vec<String> = PayloadSet::LABELS
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        menu_box(
            &names,
            set.selected,
            ui.type_menu_open,
            move |value| pay(host, PayEdit::Type(value)),
            move |open| pay(host, PayEdit::TypeMenu(open)),
        )
    }));
    body = body.push(labelled("Payload count:", 109., label(payload_count)));
    body = body.push(labelled(
        "Request count:",
        109.,
        label(request_count(payloads, positions)),
    ));
    body = body.push(hline());
    body = body.push(fold_section(
        host,
        0,
        "Payload configuration",
        "A plain list of strings, each used as a payload.",
        ui.fold_config,
        generator_config(host, set, iterator, ui, custom_lists_dir),
    ));
    body = body.push(hline());
    body = body.push(fold_section(
        host,
        1,
        "Payload processing",
        "Rules that process each payload in turn before it is used.",
        ui.fold_processing,
        processing_rules(host, &set.processor, ui.rule_selected),
    ));
    body = body.push(hline());
    body = body.push(fold_section(
        host,
        2,
        "Payload encoding",
        "URL-encode the characters given here in the finished payload, so that it travels safely in an HTTP request.",
        ui.fold_encoding,
        row![
            checkbox(set.processor.encode_enabled)
                .label("URL-encode these characters:")
                .text_size(13)
                .on_toggle(move |v| pay(host, PayEdit::Encoding(v))),
            field(".\\=<>?+&*;:\"{}|^`#", &set.processor.url_chars, move |v| {
                pay(host, PayEdit::UrlChars(v))
            })
            .width(Fill),
        ]
        .align_y(Vertical::Center)
        .spacing(8)
        .into(),
    ));
    scrollable(body).into()
}

/// A collapsible section with title, description, and fold chevron matching `Ui.section`.
fn fold_section<'a>(
    host: Host,
    id: u8,
    heading: &'static str,
    description: &'static str,
    folded: bool,
    content: View<'a>,
) -> View<'a> {
    let header = super::super::widgets::control(
        row![
            super::super::widgets::title(heading.to_owned()).size(14.5),
            space().width(Fill),
            label(if folded { "›" } else { "⌄" }).size(15),
        ]
        .align_y(Vertical::Center)
        .padding([2, 0]),
        pay(host, PayEdit::ToggleFold(id)),
        super::super::widgets::CLEAR,
    )
    .padding(0)
    .width(Fill);
    let mut col = column![header].spacing(6).padding([4, 0]);
    if !folded {
        col = col.push(note(description)).push(content);
    }
    col.into()
}

/// The payload and request counts the payloads pane shows for the set in front.
fn request_count(payloads: &PayloadsPanel, positions: usize) -> String {
    payloads
        .request_count_for(positions)
        .map_or_else(|| "unknown".to_owned(), |n| n.to_string())
}

/// The chosen generator's configuration, as the payload configuration section.
fn generator_config<'a>(
    host: Host,
    set: &'a PayloadSet,
    iterator: &'a text_editor::Content,
    ui: &'a PanelUi,
    custom_lists_dir: Option<&'a std::path::Path>,
) -> View<'a> {
    match set.selected {
        0 => simple_list_view(host, &set.simple, ui, custom_lists_dir),
        1 => {
            let path = set
                .runtime_file
                .path
                .as_ref()
                .map_or_else(String::new, |p| p.display().to_string());
            column![
                labelled(
                    "File:",
                    64.,
                    row![
                        box_label(&path, false),
                        small("Select file ...", pay(host, PayEdit::RuntimePick), 112.),
                    ]
                    .align_y(Vertical::Center)
                    .spacing(6),
                ),
                label(set.runtime_file.status.clone()).size(13),
            ]
            .spacing(8)
            .into()
        }
        2 => column![
            labelled(
                "From:",
                96.,
                field(
                    "1",
                    &set.numbers.from_text,
                    into(host, |v| PayEdit::NumbersFrom(v))
                )
                .width(64),
            ),
            labelled(
                "To:",
                96.,
                field(
                    "100",
                    &set.numbers.to_text,
                    into(host, |v| PayEdit::NumbersTo(v))
                )
                .width(64),
            ),
            labelled(
                "Step:",
                96.,
                field(
                    "1",
                    &set.numbers.step_text,
                    into(host, |v| PayEdit::NumbersStep(v))
                )
                .width(64),
            ),
            radio_row(
                host,
                "Sequential",
                "Random",
                !set.numbers.random,
                PayEdit::NumbersRandom
            ),
            radio_row(
                host,
                "Decimal",
                "Hex",
                !set.numbers.hex,
                PayEdit::NumbersHex
            ),
        ]
        .spacing(7)
        .into(),
        3 => {
            let unit_names: Vec<String> = ["Days", "Weeks", "Months", "Years"]
                .iter()
                .map(ToString::to_string)
                .collect();
            column![
                labelled(
                    "From:",
                    96.,
                    field(
                        "2020-01-01",
                        &set.dates.from,
                        into(host, |v| PayEdit::DatesFrom(v))
                    )
                    .width(120)
                ),
                labelled(
                    "To:",
                    96.,
                    field(
                        "2020-12-31",
                        &set.dates.to,
                        into(host, |v| PayEdit::DatesTo(v))
                    )
                    .width(120)
                ),
                labelled(
                    "Step:",
                    96.,
                    row![
                        field(
                            "1",
                            &set.dates.step_text,
                            into(host, |v| PayEdit::DatesStep(v))
                        )
                        .width(64),
                        container(menu_box(
                            &unit_names,
                            set.dates.unit as usize,
                            ui.unit_menu_open,
                            move |value| pay(host, PayEdit::DatesUnit(value)),
                            move |open| pay(host, PayEdit::UnitMenu(open)),
                        ))
                        .width(110),
                    ]
                    .align_y(Vertical::Top)
                    .spacing(6),
                ),
                labelled(
                    "Format:",
                    96.,
                    field(
                        "yyyy-MM-dd",
                        &set.dates.pattern,
                        into(host, |v| PayEdit::DatesPattern(v))
                    )
                    .width(140)
                ),
            ]
            .spacing(7)
            .into()
        }
        4 => column![
            labelled(
                "Character set:",
                110.,
                field(
                    "abcdefghijklmnopqrstuvwxyz0123456789",
                    &set.brute_forcer.charset,
                    into(host, |v| PayEdit::BruteCharset(v))
                )
            ),
            labelled(
                "Min length:",
                110.,
                field(
                    "1",
                    &set.brute_forcer.min_len_text,
                    into(host, |v| PayEdit::BruteMin(v))
                )
                .width(64)
            ),
            labelled(
                "Max length:",
                110.,
                field(
                    "3",
                    &set.brute_forcer.max_len_text,
                    into(host, |v| PayEdit::BruteMax(v))
                )
                .width(64)
            ),
        ]
        .spacing(7)
        .into(),
        5 => {
            let count = set.null_payloads.count_text.clone();
            let indef = set.null_payloads.indefinite;
            column![
                row![
                    radio("Generate", false, Some(indef), move |_| {
                        pay(host, PayEdit::NullIndefinite(false))
                    })
                    .text_size(13),
                    field("100", &count, into(host, |v| PayEdit::NullCount(v))).width(64),
                    label("Payloads").size(13),
                ]
                .align_y(Vertical::Center)
                .spacing(7),
                radio("Continue indefinitely", true, Some(indef), move |_| {
                    pay(host, PayEdit::NullIndefinite(true))
                })
                .text_size(13),
            ]
            .spacing(7)
            .into()
        }
        6 => substitution_view(host, set, ui),
        7 => {
            let modes = [
                (0, "No change", set.case_substitution.no_change),
                (1, "To lower case", set.case_substitution.lower),
                (2, "To upper case", set.case_substitution.upper),
                (3, "To Propername", set.case_substitution.proper_first),
                (4, "To ProperName", set.case_substitution.proper_words),
            ];
            let mut body = column![].spacing(5);
            for (index, name, on) in modes {
                body = body.push(
                    checkbox(on)
                        .label(name)
                        .text_size(13)
                        .on_toggle(move |v| pay(host, PayEdit::Case(index, v))),
                );
            }
            body.into()
        }
        8 => {
            let position_names: Vec<String> = (1
                ..=kibo::intruder::custom_iterator_generator::POSITIONS)
                .map(|i| i.to_string())
                .collect();
            let separator =
                set.custom_iterator.separators[set.custom_iterator.active_position.min(7)].clone();
            column![
                note(
                    "Each position holds a list of items, one per line. Each payload combines one \
                     item from every non-empty position, each followed by that position's separator."
                ),
                labelled("Position:", 160., container(menu_box(
                    &position_names,
                    set.custom_iterator.active_position,
                    ui.iterator_menu_open,
                    move |value| pay(host, PayEdit::IteratorPosition(value)),
                    move |open| pay(host, PayEdit::IteratorMenu(open)),
                )).width(74)),
                labelled("Items for this position:", 160., iterator_editor(host, iterator)),
                labelled("Separator after this position:", 160., field("", &separator, move |v| {
                    pay(host, PayEdit::IteratorSeparator(v))
                }).width(64)),
            ]
            .spacing(7)
            .into()
        }
        9 => column![
            labelled(
                "Base string:",
                100.,
                field(
                    "A",
                    &set.character_blocks.base,
                    into(host, |v| PayEdit::BlocksBase(v))
                )
                .width(120)
            ),
            labelled(
                "Min length:",
                100.,
                field(
                    "100",
                    &set.character_blocks.min_text,
                    into(host, |v| PayEdit::BlocksMin(v))
                )
                .width(64)
            ),
            labelled(
                "Max length:",
                100.,
                field(
                    "1000",
                    &set.character_blocks.max_text,
                    into(host, |v| PayEdit::BlocksMax(v))
                )
                .width(64)
            ),
            labelled(
                "Step:",
                100.,
                field(
                    "100",
                    &set.character_blocks.step_text,
                    into(host, |v| PayEdit::BlocksStep(v))
                )
                .width(64)
            ),
        ]
        .spacing(7)
        .into(),
        10 => {
            let from_string = set.character_frobber.from_string;
            column![
                label("Operate on:").size(13),
                radio(
                    "Base value of payload position",
                    false,
                    Some(from_string),
                    move |_| { pay(host, PayEdit::FrobberFromString(false)) }
                )
                .text_size(13),
                row![
                    radio("Specific string:", true, Some(from_string), move |_| {
                        pay(host, PayEdit::FrobberFromString(true))
                    })
                    .text_size(13),
                    field(
                        "",
                        &set.character_frobber.literal,
                        into(host, |v| PayEdit::FrobberLiteral(v))
                    )
                    .width(Fill),
                ]
                .align_y(Vertical::Center)
                .spacing(6),
            ]
            .spacing(6)
            .into()
        }
        _ => {
            let from_string = set.bit_flipper.from_string;
            let mut bit_row = row![].spacing(7).align_y(Vertical::Center);
            for (i, name) in ["1", "2", "3", "4", "5", "6", "7", "8"].iter().enumerate() {
                bit_row = bit_row.push(
                    checkbox(set.bit_flipper.bits[i])
                        .label(*name)
                        .text_size(13)
                        .on_toggle(move |v| pay(host, PayEdit::BitToggle(i, v))),
                );
            }
            column![
                label("Operate on:").size(13),
                radio(
                    "Base value of payload position",
                    false,
                    Some(from_string),
                    move |_| { pay(host, PayEdit::BitFromString(false)) }
                )
                .text_size(13),
                row![
                    radio("Specific string:", true, Some(from_string), move |_| {
                        pay(host, PayEdit::BitFromString(true))
                    })
                    .text_size(13),
                    field(
                        "",
                        &set.bit_flipper.literal,
                        into(host, |v| PayEdit::BitLiteral(v))
                    )
                    .width(Fill),
                ]
                .align_y(Vertical::Center)
                .spacing(6),
                label("Format of original data:").size(13),
                radio_row(
                    host,
                    "Literal value",
                    "ASCII hex",
                    !set.bit_flipper.as_hex,
                    PayEdit::BitHex
                ),
                label("Select bits to flip (1 is the least significant):").size(13),
                bit_row,
            ]
            .spacing(6)
            .into()
        }
    }
}

/// A horizontal pair of radios setting one boolean: the first choice is the false value.
fn radio_row<'a>(
    host: Host,
    first: &'static str,
    second: &'static str,
    first_on: bool,
    edit: fn(bool) -> PayEdit,
) -> View<'a> {
    let selected = Some(!first_on);
    row![
        radio(first, false, selected, move |_| pay(host, edit(false))).text_size(13),
        radio(second, true, selected, move |_| pay(host, edit(true))).text_size(13),
    ]
    .spacing(16)
    .align_y(Vertical::Center)
    .into()
}

fn into<'a>(host: Host, make: impl Fn(String) -> PayEdit + Copy + 'a) -> impl Fn(String) -> M + 'a {
    move |v| pay(host, make(v))
}

/// The custom iterator's items, one per line, edited in a small editor.
fn iterator_editor<'a>(host: Host, content: &'a text_editor::Content) -> View<'a> {
    text_editor(content)
        .height(120)
        .font(iced::Font::MONOSPACE)
        .size(13)
        .on_action(move |action| iterator_edit(host, action))
        .into()
}

/// The hand-built list of payloads and its buttons.
fn simple_list_view<'a>(
    host: Host,
    list: &'a kibo::intruder::simple_list_generator::SimpleListGenerator,
    ui: &'a PanelUi,
    custom_lists_dir: Option<&'a std::path::Path>,
) -> View<'a> {
    let buttons = 86.;
    let rows = column(
        list.items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let selected = ui.list_selected == Some(i);
                super::super::widgets::control(
                    container(label(item.clone()).wrapping(text::Wrapping::None))
                        .clip(true)
                        .padding([3, 7])
                        .width(Fill),
                    pay(
                        host,
                        PayEdit::SelectItem(if selected { None } else { Some(i) }),
                    ),
                    if selected {
                        super::super::widgets::SELECTED
                    } else {
                        super::super::widgets::WHITE
                    },
                )
                .padding(0)
                .width(Fill)
                .into()
            })
            .collect::<Vec<View<'a>>>(),
    );
    let mut body = column![
        row![
            column![
                small("Paste", paste_clipboard(host), buttons),
                small("Load...", pay(host, PayEdit::SimpleLoad), buttons),
                small_maybe(
                    "Remove",
                    ui.list_selected
                        .filter(|&i| i < list.items.len())
                        .map(|_| pay(host, PayEdit::SimpleRemove)),
                    buttons,
                ),
                small("Clear", pay(host, PayEdit::SimpleClear), buttons),
                small("Deduplicate", pay(host, PayEdit::SimpleDedupe), buttons),
            ]
            .spacing(5),
            box_area(scrollable(rows).height(150), 150),
        ]
        .spacing(6),
        row![
            small("Add", pay(host, PayEdit::SimpleAdd), buttons),
            field(
                "Enter a new item",
                &list.entry_text,
                into(host, |v| { PayEdit::SimpleEntry(v) })
            )
            .on_submit(pay(host, PayEdit::SimpleAdd))
            .width(Fill),
        ]
        .spacing(6),
    ]
    .spacing(7);
    // Collapsed "Add from list..." combo matching SimpleListGenerator:53-79.
    let mut from_list = column![
        super::super::widgets::control(
            box_label(list_choices::FIRST_ROW, true),
            pay(host, PayEdit::FromListMenu(!ui.from_list_open)),
            super::super::widgets::CLEAR,
        )
        .padding(0)
        .width(Fill),
    ]
    .width(Fill);
    if ui.from_list_open {
        let mut chooser = column![].width(Fill);
        for (row_idx, choice) in list_choices::offered(custom_lists_dir, SqlCatalogue::standard())
            .iter()
            .enumerate()
            .skip(1)
        {
            chooser = chooser.push(offer_row(host, row_idx, choice));
        }
        from_list = from_list.push(box_area(scrollable(chooser).height(190), 190));
    }
    body = body.push(container(from_list).padding([5, 0]));
    if !list.note.is_empty() {
        body = body.push(label(list.note.clone()).size(12));
    }
    body.into()
}

/// One row of the "Add from list" chooser: a header, or a list to add.
fn offer_row(host: Host, row_idx: usize, choice: &ListChoice) -> View<'static> {
    if choice.adds() {
        super::super::widgets::control(
            container(label(choice.name.clone()).wrapping(text::Wrapping::None))
                .clip(true)
                .padding([4, 8]),
            pay(host, PayEdit::SimpleFromList(row_idx)),
            super::super::widgets::WHITE,
        )
        .width(Fill)
        .padding(0)
        .into()
    } else {
        container(super::super::widgets::bold(choice.name.clone()).size(12))
            .padding([4, 8])
            .into()
    }
}

/// Request clipboard paste; `App::update` reads the clipboard and feeds `SimplePaste`.
fn paste_clipboard(host: Host) -> M {
    pay(host, PayEdit::SimplePasteRequest)
}

/// The character substitution rules table (with From/To header and buttons on the right,
/// matching `CharacterSubstitutionGenerator`).
fn substitution_view<'a>(host: Host, set: &'a PayloadSet, ui: &'a PanelUi) -> View<'a> {
    let header_row = paper(
        row![
            container(label("From").size(12))
                .padding([3, 7])
                .width(Fill),
            vline(),
            container(label("To").size(12)).padding([3, 7]).width(Fill),
        ]
        .height(24)
        .align_y(Vertical::Center),
        HEAD,
    )
    .width(Fill);
    let mut rows = column![].width(Fill);
    for (i, (from, to)) in set.character_substitution.rules.iter().enumerate() {
        let selected = ui.subst_selected == Some(i);
        rows = rows.push(
            super::super::widgets::control(
                row![
                    container(label(from.clone()).wrapping(text::Wrapping::None))
                        .clip(true)
                        .width(Fill)
                        .padding([3, 7]),
                    container(label(to.clone()).wrapping(text::Wrapping::None))
                        .clip(true)
                        .width(Fill)
                        .padding([3, 7]),
                ],
                pay(
                    host,
                    PayEdit::SubstSelect(if selected { None } else { Some(i) }),
                ),
                if selected {
                    super::super::widgets::SELECTED
                } else {
                    super::super::widgets::WHITE
                },
            )
            .padding(0)
            .width(Fill),
        );
    }
    let buttons = 76.;
    let has_sel = ui
        .subst_selected
        .is_some_and(|i| i < set.character_substitution.rules.len());
    let edit_msg = ui
        .subst_selected
        .filter(|&i| i < set.character_substitution.rules.len())
        .map(|i| pay(host, PayEdit::SubstDialogOpen(Some(i))));
    row![
        box_area(
            column![header_row, hline(), scrollable(rows).height(Fill)],
            150,
        ),
        column![
            small("Add", pay(host, PayEdit::SubstDialogOpen(None)), buttons),
            small_maybe("Edit", edit_msg, buttons),
            small_maybe(
                "Delete",
                has_sel.then(|| pay(host, PayEdit::SubstRemove)),
                buttons,
            ),
            small("Clear", pay(host, PayEdit::SubstClear), buttons),
        ]
        .spacing(5),
    ]
    .spacing(6)
    .into()
}

/// The ordered processing rules with Enabled/Rule header (and select-all checkbox)
/// matching `PayloadProcessor`.
pub fn processing_rules<'a>(
    host: Host,
    processor: &'a PayloadProcessor,
    selected: Option<usize>,
) -> View<'a> {
    let all_on = !processor.rules.is_empty() && processor.rules.iter().all(|r| r.enabled);
    let header_row = paper(
        row![
            container(
                checkbox(all_on)
                    .label("Enabled")
                    .size(14)
                    .text_size(12)
                    .on_toggle(move |_| pay(host, PayEdit::RuleToggleAll)),
            )
            .width(96)
            .padding([0, 8])
            .center_y(24),
            vline(),
            container(label("Rule").size(12))
                .padding([0, 6])
                .center_y(24)
                .width(Fill),
        ]
        .height(24)
        .align_y(Vertical::Center),
        HEAD,
    )
    .width(Fill);
    let mut rows = column![].width(Fill);
    for (i, rule) in processor.rules.iter().enumerate() {
        let chosen = selected == Some(i);
        rows = rows.push(
            row![
                container(
                    checkbox(rule.enabled)
                        .size(14)
                        .on_toggle(move |v| pay(host, PayEdit::RuleToggle(i, v)))
                )
                .width(96)
                .center_x(96)
                .center_y(24),
                super::super::widgets::control(
                    container(
                        label(rule.describe())
                            .wrapping(text::Wrapping::None)
                            .width(Fill),
                    )
                    .clip(true)
                    .padding([3, 6])
                    .width(Fill),
                    pay(
                        host,
                        PayEdit::RuleSelect(if chosen { None } else { Some(i) })
                    ),
                    if chosen {
                        super::super::widgets::SELECTED
                    } else {
                        super::super::widgets::WHITE
                    },
                )
                .padding(0)
                .width(Fill),
            ]
            .align_y(Vertical::Center)
            .height(24),
        );
    }
    let buttons = 78.;
    let rule_count = processor.rules.len();
    let valid_sel = selected.filter(|&i| i < rule_count);
    row![
        column![
            small("Add", rules(host, RuleEvent::Add), buttons),
            small_maybe(
                "Edit",
                valid_sel.map(|_| rules(host, RuleEvent::Edit)),
                buttons
            ),
            small_maybe(
                "Remove",
                valid_sel.map(|_| rules(host, RuleEvent::Remove)),
                buttons,
            ),
            small_maybe(
                "Up",
                valid_sel
                    .filter(|&i| i > 0)
                    .map(|_| rules(host, RuleEvent::Up)),
                buttons,
            ),
            small_maybe(
                "Down",
                valid_sel
                    .filter(|&i| i + 1 < rule_count)
                    .map(|_| rules(host, RuleEvent::Down)),
                buttons,
            ),
        ]
        .spacing(5),
        box_area(
            column![header_row, hline(), scrollable(rows).height(Fill)],
            166,
        ),
    ]
    .spacing(6)
    .into()
}

// ---------------------------------------------------------------- dialogs

/// Where a dialog's OK and Cancel send their events.
#[derive(Debug, Clone, Copy)]
enum DialogKind {
    Rule,
    Extract,
    Subst,
}

fn dialog_ok(host: Host, kind: DialogKind) -> M {
    match (host, kind) {
        (Host::Tab, DialogKind::Rule) => tab(TabEvent::Rules(RuleEvent::DialogOk)),
        (Host::Tab, DialogKind::Extract) => tab(TabEvent::Extract(ExtractEvent::Ok)),
        (Host::Tab, DialogKind::Subst) => tab(TabEvent::Pay(PayEdit::SubstOk)),
        (Host::Window(id), DialogKind::Rule) => {
            M::AttackRun(id, RunEvent::Rules(RuleEvent::DialogOk))
        }
        (Host::Window(id), DialogKind::Extract) => {
            M::AttackRun(id, RunEvent::Extract(ExtractEvent::Ok))
        }
        (Host::Window(id), DialogKind::Subst) => M::AttackRun(id, RunEvent::Pay(PayEdit::SubstOk)),
    }
}

fn dialog_cancel(host: Host, kind: DialogKind) -> M {
    match (host, kind) {
        (Host::Tab, DialogKind::Rule) => tab(TabEvent::Rules(RuleEvent::DialogCancel)),
        (Host::Tab, DialogKind::Extract) => tab(TabEvent::Extract(ExtractEvent::Cancel)),
        (Host::Tab, DialogKind::Subst) => tab(TabEvent::Pay(PayEdit::SubstCancel)),
        (Host::Window(id), DialogKind::Rule) => {
            M::AttackRun(id, RunEvent::Rules(RuleEvent::DialogCancel))
        }
        (Host::Window(id), DialogKind::Extract) => {
            M::AttackRun(id, RunEvent::Extract(ExtractEvent::Cancel))
        }
        (Host::Window(id), DialogKind::Subst) => {
            M::AttackRun(id, RunEvent::Pay(PayEdit::SubstCancel))
        }
    }
}

/// A dialog's title, its rule and its buttons, as the popups are framed.
fn dialog_frame<'a>(
    host: Host,
    kind: DialogKind,
    title: &'static str,
    body: View<'a>,
    ok_enabled: bool,
) -> View<'a> {
    let ok_button: View<'a> = if ok_enabled {
        super::super::widgets::primary("OK", dialog_ok(host, kind)).into()
    } else {
        button(
            bold("OK")
                .size(13)
                .color(iced::Color::from_rgb8(140, 140, 140)),
        )
        .padding([6, 16])
        .style(|theme: &iced::Theme, _| button::Style {
            background: Some(super::super::widgets::surface(theme, HEAD).into()),
            text_color: iced::Color::from_rgb8(140, 140, 140),
            border: iced::Border::default().rounded(3),
            ..Default::default()
        })
        .into()
    };
    column![
        row![
            super::super::widgets::title(title.to_owned()),
            space().width(Fill),
            super::super::widgets::link("×", dialog_cancel(host, kind)),
        ],
        super::super::widgets::hline(),
        body,
        row![
            space().width(Fill),
            ok_button,
            super::super::widgets::btn("Cancel", dialog_cancel(host, kind)),
        ]
        .spacing(8)
        .align_y(Vertical::Center),
    ]
    .spacing(10)
    .into()
}

/// The add/edit payload processing rule dialog, as `PayloadProcessor.RuleDialog` lays it out:
/// a `?` help mark beside the guidance line, the `"Select rule type"` combo across the width,
/// and under it only what that rule type needs. OK stays disabled until a type is picked.
pub fn rule_dialog<'a>(host: Host, draft: &'a RuleDraft) -> View<'a> {
    use kibo::intruder::payload_processor::RuleKind;
    let picked = draft.kind;
    let current_label = picked
        .and_then(|i| RuleKind::ALL.get(i))
        .map_or("Select rule type", |k| k.label());
    let mut picker = column![
        super::super::widgets::control(
            box_label(current_label, true),
            rules(host, RuleEvent::KindMenu(!draft.kind_menu_open)),
            super::super::widgets::CLEAR,
        )
        .padding(0)
        .width(Fill)
    ]
    .width(Fill);
    if draft.kind_menu_open {
        let mut kind_list = column![].width(Fill);
        for (i, kind) in RuleKind::ALL.iter().enumerate() {
            kind_list = kind_list.push(
                super::super::widgets::control(
                    container(
                        row![
                            label(if picked == Some(i) { "✓" } else { "" }).width(14),
                            label(kind.label().to_owned()).wrapping(text::Wrapping::None)
                        ]
                        .padding([3, 7]),
                    ),
                    rules(host, RuleEvent::Kind(i)),
                    if picked == Some(i) {
                        super::super::widgets::SELECTED
                    } else {
                        super::super::widgets::WHITE
                    },
                )
                .width(Fill)
                .padding(0),
            );
        }
        picker = picker.push(container(box_area(scrollable(kind_list), 210)).padding([2, 0]));
    }
    let mut right = column![
        label("Enter the details of the payload processing rule.").size(13),
        picker,
    ]
    .spacing(10)
    .width(Fill);
    if let Some(kind) = picked {
        right = right.push(kind_fields(host, kind, draft));
    }
    let help = container(label("?").size(12).color(super::super::widgets::INK))
        .width(20)
        .height(20)
        .center_x(20)
        .center_y(20)
        .style(|theme: &iced::Theme| container::Style {
            background: Some(super::super::widgets::surface(theme, WHITE).into()),
            border: iced::Border::default()
                .width(1)
                .color(super::super::widgets::surface(theme, LINE))
                .rounded(10),
            ..Default::default()
        });
    let body = row![help, right].spacing(12).width(520);
    dialog_frame(
        host,
        DialogKind::Rule,
        if draft.editing.is_some() {
            "Edit payload processing rule"
        } else {
            "Add payload processing rule"
        },
        body.into(),
        picked.is_some(),
    )
}

/// The fields one rule kind shows; each kind reads and writes only its own draft fields.
fn kind_fields<'a>(host: Host, kind: usize, draft: &'a RuleDraft) -> View<'a> {
    use kibo::intruder::payload_processor::RuleKind;
    let rule = RuleKind::ALL[kind.min(RuleKind::ALL.len() - 1)];
    let text_box = |placeholder: &'static str, value: &'a str, make: fn(String) -> RuleField| {
        field(placeholder, value, move |v| {
            rules(host, RuleEvent::DialogField(make(v)))
        })
    };
    let pick = |names: &'static [&'static str], chosen: usize, event: fn(usize) -> RuleField| {
        let mut list = column![].width(Fill);
        for (i, name) in names.iter().enumerate() {
            list = list.push(
                super::super::widgets::control(
                    container(
                        row![
                            label(if i == chosen { "✓" } else { "" }).width(14),
                            label((*name).to_owned())
                        ]
                        .padding([3, 7]),
                    ),
                    rules(host, RuleEvent::DialogField(event(i))),
                    if i == chosen {
                        super::super::widgets::SELECTED
                    } else {
                        super::super::widgets::WHITE
                    },
                )
                .width(Fill)
                .padding(0),
            );
        }
        box_area(scrollable(list).height(132), 132)
    };
    match rule {
        RuleKind::Prefix => labelled(
            "Prefix:",
            96.,
            text_box("", &draft.prefix, RuleField::Prefix),
        )
        .into(),
        RuleKind::Suffix => labelled(
            "Suffix:",
            96.,
            text_box("", &draft.suffix, RuleField::Suffix),
        )
        .into(),
        RuleKind::MatchReplace => column![
            labelled(
                "Match regex:",
                96.,
                text_box("", &draft.match_regex, RuleField::MatchRegex)
            ),
            labelled(
                "Replace with:",
                96.,
                text_box("", &draft.replace_with, RuleField::ReplaceWith)
            ),
        ]
        .spacing(7)
        .into(),
        RuleKind::Substring => column![
            labelled(
                "From:",
                96.,
                field("0", &draft.from, number_field(host, RuleField::From))
            ),
            labelled(
                "Length:",
                96.,
                field("0", &draft.length, number_field(host, RuleField::Length))
            ),
        ]
        .spacing(7)
        .into(),
        RuleKind::ReverseSubstring => column![
            labelled(
                "From:",
                96.,
                field("0", &draft.rfrom, number_field(host, RuleField::RevFrom))
            ),
            labelled(
                "Length:",
                96.,
                field(
                    "0",
                    &draft.rlength,
                    number_field(host, RuleField::RevLength)
                )
            ),
        ]
        .spacing(7)
        .into(),
        RuleKind::Case => pick(CASES, draft.case, RuleField::Case),
        RuleKind::Encode => pick(ENCODINGS, draft.encode, RuleField::Encode),
        RuleKind::Decode => pick(DECODINGS, draft.decode, RuleField::Decode),
        RuleKind::Hash => pick(HASHES, draft.hash, RuleField::Hash),
        RuleKind::Raw => pick(RAW_MODES, draft.raw, RuleField::Raw),
        RuleKind::Skip => labelled(
            "Match regex:",
            96.,
            text_box("", &draft.skip_regex, RuleField::SkipRegex),
        )
        .into(),
        RuleKind::Base => labelled(
            "Placeholder to replace:",
            148.,
            text_box(
                "{base}",
                &draft.base_placeholder,
                RuleField::BasePlaceholder,
            ),
        )
        .into(),
        RuleKind::Collaborator => column![
            labelled(
                "Placeholder regex to replace:",
                182.,
                text_box("\\{domain\\}", &draft.collab_regex, RuleField::CollabRegex)
            ),
            labelled(
                "Include Collaborator server location:",
                214.,
                checkbox(draft.location).on_toggle(move |v| rules(
                    host,
                    RuleEvent::DialogField(RuleField::Location(v))
                ))
            ),
        ]
        .spacing(7)
        .into(),
    }
}

fn number_field(host: Host, which: fn(String) -> RuleField) -> impl Fn(String) -> M {
    move |v| rules(host, RuleEvent::DialogField(which(v)))
}

/// The grep - extract add/edit dialog (always titled `"Define extract grep item"`,
/// matching `OptionsPanel.editExtract`).
pub fn extract_dialog<'a>(host: Host, draft: &'a ExtractDraft) -> View<'a> {
    let field_of = |make: fn(String) -> ExtractField, value: &str, placeholder: &'static str| {
        field(placeholder, value, move |v| {
            extract(host, ExtractEvent::Field(make(v)))
        })
    };
    let body = column![
        label(
            "Specify the expression that precedes the value and the delimiter that terminates \
             it, or a regex whose first capture group is the value. Without an end delimiter, \
             the value extends to the end of the line."
        )
        .size(12),
        labelled(
            "column name:",
            140.,
            field_of(ExtractField::Name, &draft.name, "")
        ),
        labelled(
            "start after expression:",
            140.,
            field_of(ExtractField::Start, &draft.start, "")
        ),
        labelled(
            "end at delimiter:",
            140.,
            field_of(ExtractField::End, &draft.end, "")
        ),
        labelled(
            "or extract by regex:",
            140.,
            field_of(ExtractField::Regex, &draft.regex, "")
        ),
        checkbox(draft.case)
            .label("case sensitive match")
            .text_size(13)
            .on_toggle(move |v| extract(host, ExtractEvent::Field(ExtractField::Case(v)))),
        checkbox(draft.no_headers)
            .label("exclude HTTP headers")
            .text_size(13)
            .on_toggle(move |v| extract(host, ExtractEvent::Field(ExtractField::NoHeaders(v)))),
    ]
    .spacing(8)
    .width(430);
    dialog_frame(
        host,
        DialogKind::Extract,
        "Define extract grep item",
        body.into(),
        true,
    )
}

/// The character substitution rule add/edit dialog.
pub fn substitution_dialog<'a>(host: Host, draft: &'a SubstDraft) -> View<'a> {
    let body = column![
        labelled(
            "From:",
            96.,
            field("", &draft.from, move |v| {
                pay(host, PayEdit::SubstField(SubstField::From(v)))
            })
        ),
        labelled(
            "To:",
            96.,
            field("", &draft.to, move |v| {
                pay(host, PayEdit::SubstField(SubstField::To(v)))
            })
        ),
    ]
    .spacing(8)
    .width(300);
    dialog_frame(
        host,
        DialogKind::Subst,
        if draft.editing.is_some() {
            "Edit substitution rule"
        } else {
            "Add substitution rule"
        },
        body.into(),
        true,
    )
}

// ---------------------------------------------------------------- pool

fn maybe_field<'a>(
    placeholder: &str,
    value: &str,
    enabled: bool,
    on_input: impl Fn(String) -> M + 'a,
) -> TextInput<'a, M> {
    if enabled {
        field(placeholder, value, on_input)
    } else {
        text_input(placeholder, value)
            .padding([4, 7])
            .size(13)
            .style(|theme: &iced::Theme, _| text_input::Style {
                background: super::super::widgets::surface(theme, HEAD).into(),
                border: iced::Border::default()
                    .width(1)
                    .color(super::super::widgets::surface(theme, LINE))
                    .rounded(3),
                icon: iced::Color::from_rgb8(140, 140, 140),
                placeholder: iced::Color::from_rgb8(140, 140, 140),
                value: iced::Color::from_rgb8(140, 140, 140),
                selection: super::super::widgets::surface(theme, SELECTED),
            })
    }
}

fn maybe_checkbox<'a>(
    caption: &'static str,
    value: bool,
    enabled: bool,
    on_toggle: impl Fn(bool) -> M + 'a,
) -> View<'a> {
    if enabled {
        checkbox(value)
            .label(caption)
            .text_size(13)
            .on_toggle(on_toggle)
            .into()
    } else {
        checkbox(value).label(caption).text_size(13).into()
    }
}

fn maybe_radio<'a, V: Copy + Eq + 'a>(
    caption: &'static str,
    value: V,
    selected: Option<V>,
    enabled: bool,
    on_click: impl Fn(V) -> M + 'a,
) -> View<'a> {
    if enabled {
        radio(caption, value, selected, on_click)
            .text_size(13)
            .into()
    } else {
        radio(caption, value, selected, |_| M::Ignore)
            .text_size(13)
            .style(|theme: &iced::Theme, _| {
                let muted = iced::Color::from_rgb8(150, 150, 150);
                radio::Style {
                    background: super::super::widgets::surface(theme, HEAD).into(),
                    dot_color: muted,
                    border_width: 1.,
                    border_color: super::super::widgets::surface(theme, LINE),
                    text_color: Some(muted),
                }
            })
            .into()
    }
}

/// The resource pool chooser, laid out as `ResourcePoolPanel` draws it:
/// 7-column scrollable table with radio marks, then the new-pool form with
/// concurrency, delay (Fixed / Random / Increment), and automatic throttling.
pub fn pool_view<'a>(
    host: Host,
    pools: &'a [ResourcePool],
    choice: &'a PoolChoice,
    ui: &'a PanelUi,
) -> View<'a> {
    let mut body = column![
        label(
            "Specify the resource pool in which the attack will be run. Resource pools are used \
             to manage the usage of system resources across multiple tasks."
        )
        .size(12),
    ]
    .spacing(10)
    .padding(11)
    .width(Fill);
    body = body.push(
        radio(
            "Use existing resource pool",
            true,
            Some(choice.use_existing),
            move |_| pool(host, PoolEvent::UseExisting(true)),
        )
        .text_size(13),
    );
    // 7-column table matching ResourcePoolPanel widths:
    // Selected(58), Resource pool(136), Concurrent requests(116), Request delay(84),
    // Random delay(92), Delay increment(104), Auto throttle(96). Total = 686px.
    const W: [f32; 7] = [58., 136., 116., 84., 92., 104., 96.];
    const HEADS: [&str; 7] = [
        "Selected",
        "Resource pool",
        "Concurrent requests",
        "Request delay",
        "Random delay",
        "Delay increment",
        "Auto throttle",
    ];
    let total_w: f32 = W.iter().sum::<f32>() + 6.;
    let mut header_row = row![].height(26).align_y(Vertical::Center);
    for (idx, (&name, &w)) in HEADS.iter().zip(W.iter()).enumerate() {
        header_row = header_row.push(
            container(label(name).size(12).wrapping(text::Wrapping::None))
                .width(w)
                .padding([0, 6])
                .clip(true),
        );
        if idx + 1 < W.len() {
            header_row = header_row.push(vline());
        }
    }
    let mut rows = column![paper(header_row, HEAD).width(total_w), hline()].width(total_w);
    for existing in pools {
        let chosen = choice.use_existing && choice.existing == existing.name;
        let conc_text = if existing.limit_concurrent {
            existing.concurrent.to_string()
        } else {
            "Unlimited".to_owned()
        };
        let radio_mark = container(
            radio("", true, Some(chosen), {
                let name = existing.name.clone();
                move |_| pool(host, PoolEvent::Choose(name.clone()))
            })
            .size(13),
        )
        .width(W[0])
        .center_x(W[0])
        .center_y(24);
        let col_cell = |text_val: String, w: f32| {
            container(label(text_val).size(12.5).wrapping(text::Wrapping::None))
                .width(w)
                .padding([0, 6])
                .clip(true)
        };
        // Radio indicates the chosen pool; rows stay white as ResourcePoolPanel specifies.
        rows = rows.push(
            super::super::widgets::control(
                row![
                    radio_mark,
                    col_cell(existing.name.clone(), W[1]),
                    col_cell(conc_text, W[2]),
                    col_cell(existing.request_delay_text(), W[3]),
                    col_cell(existing.random_delay_text().to_owned(), W[4]),
                    col_cell(existing.delay_increment_text(), W[5]),
                    col_cell(existing.auto_throttle_text().to_owned(), W[6]),
                ]
                .align_y(Vertical::Center)
                .height(26),
                pool(host, PoolEvent::Choose(existing.name.clone())),
                super::super::widgets::WHITE,
            )
            .padding(0)
            .width(total_w),
        );
        rows = rows.push(hline());
    }
    body = body.push(box_area(
        scrollable(rows)
            .direction(scrollable::Direction::Both {
                vertical: Default::default(),
                horizontal: Default::default(),
            })
            .width(Fill)
            .height(Fill),
        220,
    ));
    body = body.push(
        radio(
            "Create new resource pool",
            true,
            Some(!choice.use_existing),
            move |_| pool(host, PoolEvent::UseExisting(false)),
        )
        .text_size(13),
    );
    let np = &choice.new_pool;
    let concurrent = np.concurrent.to_string();
    let delay_ms = np.delay_ms.to_string();
    let increment_ms = np.increment_ms.to_string();
    let delay_on = np.delay_on;
    let delay_mode = np.delay_mode;
    let throttle_on = np.throttle_on;
    let other_on = ui.pool_other_on || !np.throttle_other.is_empty();
    body = body.push(labelled(
        "Name:",
        54.,
        field("", &np.name, move |v| pool(host, PoolEvent::NewName(v))),
    ));
    body = body.push(
        row![
            container(
                checkbox(np.limit_concurrent)
                    .label("Maximum concurrent requests:")
                    .text_size(13)
                    .on_toggle(move |v| pool(host, PoolEvent::NewLimit(v)))
            )
            .width(214),
            maybe_field("10", &concurrent, np.limit_concurrent, move |v| {
                pool(host, PoolEvent::NewConcurrent(v))
            })
            .width(64),
        ]
        .align_y(Vertical::Center)
        .spacing(6),
    );
    body = body.push(
        row![
            container(
                checkbox(delay_on)
                    .label("Delay between requests:")
                    .text_size(13)
                    .on_toggle(move |v| pool(host, PoolEvent::NewDelay(v)))
            )
            .width(214),
            maybe_field("0", &delay_ms, delay_on, move |v| {
                pool(host, PoolEvent::NewDelayMs(v))
            })
            .width(64),
            label("milliseconds").size(13),
        ]
        .align_y(Vertical::Center)
        .spacing(6),
    );
    body = body.push(
        column![
            maybe_radio(
                "Fixed",
                DelayMode::Fixed,
                Some(delay_mode),
                delay_on,
                move |_| pool(host, PoolEvent::NewDelayMode(DelayMode::Fixed)),
            ),
            maybe_radio(
                "With random variations",
                DelayMode::Random,
                Some(delay_mode),
                delay_on,
                move |_| pool(host, PoolEvent::NewDelayMode(DelayMode::Random)),
            ),
            row![
                container(maybe_radio(
                    "Increase delay in increments of",
                    DelayMode::Increment,
                    Some(delay_mode),
                    delay_on,
                    move |_| pool(host, PoolEvent::NewDelayMode(DelayMode::Increment)),
                ))
                .width(198),
                maybe_field(
                    "0",
                    &increment_ms,
                    delay_on && delay_mode == DelayMode::Increment,
                    move |v| pool(host, PoolEvent::NewIncrementMs(v)),
                )
                .width(64),
                label("milliseconds").size(13),
            ]
            .align_y(Vertical::Center)
            .spacing(6),
        ]
        .padding(iced::Padding::default().left(16.))
        .spacing(5),
    );
    body = body.push(
        checkbox(throttle_on)
            .label("Automatic throttling")
            .text_size(13)
            .on_toggle(move |v| pool(host, PoolEvent::NewThrottle(v))),
    );
    body = body.push(
        column![
            maybe_checkbox("429", np.throttle_429, throttle_on, move |v| {
                pool(host, PoolEvent::NewThrottle429(v))
            }),
            maybe_checkbox("503", np.throttle_503, throttle_on, move |v| {
                pool(host, PoolEvent::NewThrottle503(v))
            }),
            maybe_checkbox("Other", other_on, throttle_on, move |v| {
                pool(host, PoolEvent::NewThrottleOtherToggle(v))
            }),
            container(label("CSV format (e.g. 504,505)").size(12))
                .padding(iced::Padding::default().left(20.)),
            container(
                maybe_field("", &np.throttle_other, throttle_on && other_on, move |v| {
                    pool(host, PoolEvent::NewThrottleOther(v))
                },)
                .width(214)
            )
            .padding(iced::Padding::default().left(18.)),
        ]
        .padding(iced::Padding::default().left(16.))
        .spacing(6),
    );
    scrollable(body).into()
}

// ---------------------------------------------------------------- settings

fn section_header<'a>(host: Host, heading: &'static str, kind: OptionsSection) -> View<'a> {
    let restore = super::super::widgets::control(
        label("↺").size(14),
        settings(host, SettingsEdit::ResetSection(kind)),
        super::super::widgets::CLEAR,
    )
    .padding([1, 5]);
    row![
        super::super::widgets::title(heading.to_owned()).size(15),
        space().width(Fill),
        restore,
    ]
    .align_y(Vertical::Center)
    .into()
}

fn labelled_top<'a>(caption: &'static str, width: f32, content: impl Into<View<'a>>) -> View<'a> {
    row![
        container(label(caption).size(13))
            .width(width)
            .padding(iced::Padding::default().top(2.)),
        content.into(),
    ]
    .spacing(6)
    .into()
}

/// Boxed white override row matching `OptionsPanel.overrideRow` (`SmallSwitch` + label).
fn override_row<'a>(
    host: Host,
    on: bool,
    caption: &'static str,
    make: impl Fn(bool) -> SettingsEdit + Copy + 'a,
) -> View<'a> {
    container(
        toggler(on)
            .label(caption)
            .size(16)
            .text_size(13)
            .spacing(12)
            .on_toggle(move |v| settings(host, make(v))),
    )
    .padding([9, 12])
    .width(Fill)
    .style(box_style)
    .into()
}

/// The attack settings pane, in `OptionsPanel`'s exact section order, labels,
/// restore-defaults buttons, indentation, and override switches.
pub fn settings_view<'a>(host: Host, options: &'a OptionsPanel, ui: &'a PanelUi) -> View<'a> {
    let mut body = column![].spacing(6).padding(11).width(Fill);
    body = body
        .push(section_header(host, "Save attack", OptionsSection::Save))
        .push(note(
            "Keep this attack with the project once it finishes. A saved attack is stored in a \
             folder alongside the project file and can be reopened from Intruder > Open saved \
             attack.",
        ))
        .push(tick(
            host,
            "Save attack to project file",
            options.save_to_project,
            |v| SettingsEdit::SaveToProject(v),
        ))
        .push(hline());
    body = body
        .push(section_header(
            host,
            "Request headers",
            OptionsSection::Headers,
        ))
        .push(note(
            "Which request headers Intruder keeps up to date itself during an attack.",
        ))
        .push(tick(
            host,
            "update Content-Length header",
            options.update_content_length,
            |v| SettingsEdit::UpdateLength(v),
        ))
        .push(tick(
            host,
            "Set Connection header",
            options.set_connection_header,
            |v| SettingsEdit::ConnectionHeader(v),
        ))
        .push(hline());
    body = body
        .push(section_header(
            host,
            "Error handling",
            OptionsSection::Errors,
        ))
        .push(note(
            "What Intruder does when a network error occurs during the attack.",
        ))
        .push(labelled(
            "Number of retries on network failure:",
            210.,
            field("3", &options.retries_text, move |v| {
                settings(host, SettingsEdit::Retries(v))
            })
            .width(64),
        ))
        .push(labelled(
            "Pause before retry (milliseconds):",
            210.,
            field("2000", &options.retry_pause_text, move |v| {
                settings(host, SettingsEdit::RetryPause(v))
            })
            .width(64),
        ))
        .push(hline());
    body = body
        .push(section_header(
            host,
            "Attack results",
            OptionsSection::Results,
        ))
        .push(note("What is recorded in the attack results."))
        .push(tick(host, "store requests", options.store_requests, |v| {
            SettingsEdit::StoreRequests(v)
        }))
        .push(tick(
            host,
            "store responses",
            options.store_responses,
            |v| SettingsEdit::StoreResponses(v),
        ))
        .push(tick(
            host,
            "make unmodified baseline request",
            options.baseline_request,
            |v| SettingsEdit::Baseline(v),
        ))
        .push(tick(
            host,
            "use denial-of-service mode (no results)",
            options.dos_mode,
            |v| SettingsEdit::Dos(v),
        ))
        .push(tick(
            host,
            "Store full payloads",
            options.store_full_payloads,
            |v| SettingsEdit::StoreFullPayloads(v),
        ))
        .push(hline());
    body = body
        .push(section_header(
            host,
            "Auto-pause attack",
            OptionsSection::AutoPause,
        ))
        .push(note(
            "Pause the attack by itself when an expression you give is found in a response, or \
             is absent from one.",
        ))
        .push(tick(host, "enable auto-pause", options.auto_pause, |v| {
            SettingsEdit::AutoPause(v)
        }))
        .push(labelled_top(
            "Options:",
            68.,
            column![
                radio(
                    "Pause if an expression in the list appears in a response",
                    false,
                    Some(options.pause_on_missing),
                    move |_| settings(host, SettingsEdit::PauseMissing(false)),
                )
                .text_size(13),
                radio(
                    "Pause if an expression in the list is missing from a response",
                    true,
                    Some(options.pause_on_missing),
                    move |_| settings(host, SettingsEdit::PauseMissing(true)),
                )
                .text_size(13),
            ]
            .spacing(4),
        ))
        .push(expression_list(
            host,
            ListTarget::Pause,
            &options.pause_expressions,
            &ui.pause_entry,
            ui.pause_selected,
        ))
        .push(labelled_top(
            "Match type:",
            84.,
            radio_pair_settings(host, "Simple string", "Regex", !options.pause_regex, |v| {
                SettingsEdit::PauseRegex(v)
            }),
        ))
        .push(tick(
            host,
            "Case-sensitive match",
            options.pause_case_sensitive,
            |v| SettingsEdit::PauseCase(v),
        ))
        .push(hline());
    body = body
        .push(section_header(
            host,
            "Grep - Match",
            OptionsSection::GrepMatch,
        ))
        .push(note(
            "Flag the results whose responses contain the expressions listed here.",
        ))
        .push(tick(
            host,
            "Flag responses matching these expressions:",
            options.flag_matches,
            |v| SettingsEdit::FlagMatches(v),
        ))
        .push(expression_list(
            host,
            ListTarget::Match,
            &options.grep_expressions,
            &ui.match_entry,
            ui.match_selected,
        ))
        .push(labelled_top(
            "Match type:",
            84.,
            radio_pair_settings(host, "Simple string", "Regex", !options.match_regex, |v| {
                SettingsEdit::MatchRegex(v)
            }),
        ))
        .push(tick(
            host,
            "case sensitive match",
            options.match_case_sensitive,
            |v| SettingsEdit::MatchCase(v),
        ))
        .push(tick(
            host,
            "exclude HTTP headers",
            options.match_exclude_headers,
            |v| SettingsEdit::MatchNoHeaders(v),
        ))
        .push(hline());
    body = body
        .push(section_header(
            host,
            "Grep - Extract",
            OptionsSection::GrepExtract,
        ))
        .push(note(
            "Pull useful values out of the responses into the attack results table.",
        ))
        .push(tick(
            host,
            "Extract the following items from responses:",
            options.extract_enabled,
            |v| SettingsEdit::ExtractOn(v),
        ))
        .push(extract_rules(host, &options.extracts, ui.extract_selected))
        .push(labelled(
            "Maximum capture length:",
            160.,
            field("100", &options.extract_max_text, move |v| {
                settings(host, SettingsEdit::ExtractMax(v))
            })
            .width(64),
        ))
        .push(hline());
    let pg_on = options.payload_grep_enabled;
    body = body
        .push(section_header(
            host,
            "Grep - Payloads",
            OptionsSection::GrepPayloads,
        ))
        .push(note(
            "Flag the results whose responses reflect the payload that was sent.",
        ))
        .push(tick(
            host,
            "search responses for payload strings",
            pg_on,
            |v| SettingsEdit::PayloadGrep(v),
        ))
        .push(
            column![
                maybe_checkbox(
                    "case sensitive match",
                    options.payload_case_sensitive,
                    pg_on,
                    move |v| { settings(host, SettingsEdit::PayloadCase(v)) }
                ),
                maybe_checkbox(
                    "exclude HTTP headers",
                    options.payload_exclude_headers,
                    pg_on,
                    move |v| { settings(host, SettingsEdit::PayloadNoHeaders(v)) }
                ),
                maybe_checkbox(
                    "Match against pre-URL-encoded payloads",
                    options.payload_pre_encoded,
                    pg_on,
                    move |v| settings(host, SettingsEdit::PayloadPreEncoded(v)),
                ),
            ]
            .padding(iced::Padding::default().left(17.))
            .spacing(5),
        )
        .push(hline());
    let redirects = ["Never", "On-site only", "In-scope only", "Always"];
    let mut redirect_rows = column![].spacing(4);
    let current = options.redirect_index();
    for (i, name) in redirects.iter().enumerate() {
        redirect_rows = redirect_rows.push(
            radio(*name, i as u8, Some(current as u8), move |_| {
                settings(host, SettingsEdit::Redirect(i))
            })
            .text_size(13),
        );
    }
    body = body
        .push(section_header(
            host,
            "Redirections",
            OptionsSection::Redirects,
        ))
        .push(note(
            "What Intruder does with redirections during an attack.",
        ))
        .push(labelled_top("Follow redirections:", 120., redirect_rows))
        .push(tick(
            host,
            "Process cookies in redirections",
            options.cookies_in_redirects,
            |v| SettingsEdit::RedirectCookies(v),
        ))
        .push(hline());
    body = body
        .push(section_header(
            host,
            "HTTP/1 connection reuse",
            OptionsSection::H1Reuse,
        ))
        .push(note(
            "Whether Intruder sends several HTTP/1 requests over one connection in this attack. \
             Reusing connections can make the attack faster.",
        ))
        .push(override_row(
            host,
            options.h1_override,
            "Override the project-level HTTP/1 setting",
            SettingsEdit::H1Override,
        ))
        .push(
            container(maybe_checkbox(
                "Reuse HTTP/1 connections if the server supports it",
                options.h1_reuse,
                options.h1_override,
                move |v| settings(host, SettingsEdit::H1Reuse(v)),
            ))
            .padding(iced::Padding::default().top(4.).left(16.)),
        )
        .push(hline());
    body = body
        .push(section_header(
            host,
            "HTTP version",
            OptionsSection::H2Version,
        ))
        .push(note(
            "Whether Intruder starts with HTTP/1 or HTTP/2 on TLS connections in this attack.",
        ))
        .push(override_row(
            host,
            options.h2_override,
            "Override the project-level HTTP/2 setting",
            SettingsEdit::H2Override,
        ))
        .push(
            container(maybe_checkbox(
                "Default to HTTP/2 if the server supports it",
                options.h2_default,
                options.h2_override,
                move |v| settings(host, SettingsEdit::H2Default(v)),
            ))
            .padding(iced::Padding::default().top(4.).left(16.)),
        );
    scrollable(body).into()
}

fn tick<'a>(
    host: Host,
    name: &'static str,
    value: bool,
    make: impl Fn(bool) -> SettingsEdit + Copy + 'a,
) -> View<'a> {
    checkbox(value)
        .label(name)
        .text_size(13)
        .on_toggle(move |v| settings(host, make(v)))
        .into()
}

fn radio_pair_settings<'a>(
    host: Host,
    first: &'static str,
    second: &'static str,
    first_on: bool,
    make: impl Fn(bool) -> SettingsEdit + Copy + 'a,
) -> View<'a> {
    let selected = Some(!first_on);
    column![
        radio(first, false, selected, move |_| settings(host, make(false))).text_size(13),
        radio(second, true, selected, move |_| settings(host, make(true))).text_size(13),
    ]
    .spacing(4)
    .into()
}

fn note(text: &str) -> View<'static> {
    label(text.to_owned())
        .size(12)
        .color(super::super::widgets::INK)
        .into()
}

/// The extract rules table with its buttons; double-clicking a row edits it.
fn extract_rules<'a>(host: Host, extracts: &'a [ExtractRule], selected: Option<usize>) -> View<'a> {
    let mut rows = column![].width(Fill);
    for (i, x) in extracts.iter().enumerate() {
        let chosen = selected == Some(i);
        let name = if x.name.trim().is_empty() {
            String::new()
        } else {
            format!("{}: ", x.name.trim())
        };
        let row_bg = if chosen {
            super::super::widgets::SELECTED
        } else {
            super::super::widgets::WHITE
        };
        rows = rows.push(
            mouse_area(
                paper(
                    container(
                        label(format!("{}{}", name, OptionsPanel::describe_extract(x)))
                            .wrapping(text::Wrapping::None),
                    )
                    .clip(true)
                    .padding([4, 7])
                    .width(Fill),
                    row_bg,
                )
                .width(Fill),
            )
            .on_press(extract(
                host,
                ExtractEvent::Select(if chosen { None } else { Some(i) }),
            ))
            .on_double_click(extract(host, ExtractEvent::EditRow(i))),
        );
    }
    let buttons = 78.;
    let extract_count = extracts.len();
    let valid_sel = selected.filter(|&i| i < extract_count);
    column![
        row![
            column![
                small("Add", extract(host, ExtractEvent::Add), buttons),
                small_maybe(
                    "Edit",
                    valid_sel.map(|_| extract(host, ExtractEvent::Edit)),
                    buttons
                ),
                small_maybe(
                    "Remove",
                    valid_sel.map(|_| extract(host, ExtractEvent::Remove)),
                    buttons,
                ),
                small_maybe(
                    "Duplicate",
                    valid_sel.map(|_| extract(host, ExtractEvent::Duplicate)),
                    buttons,
                ),
                small_maybe(
                    "Up",
                    valid_sel
                        .filter(|&i| i > 0)
                        .map(|_| extract(host, ExtractEvent::Up)),
                    buttons,
                ),
                small_maybe(
                    "Down",
                    valid_sel
                        .filter(|&i| i + 1 < extract_count)
                        .map(|_| extract(host, ExtractEvent::Down)),
                    buttons,
                ),
                small("Clear", extract(host, ExtractEvent::Clear), buttons),
            ]
            .spacing(5),
            box_area(scrollable(rows).height(Fill), 184),
        ]
        .spacing(6),
    ]
    .spacing(6)
    .into()
}

/// One expression list: Paste, Load, Remove and Clear beside the list, then
/// Add with its entry field under it (150px height matching `ExpressionList`).
pub fn expression_list<'a>(
    host: Host,
    target: ListTarget,
    items: &'a [String],
    entry: &'a str,
    selected: Option<usize>,
) -> View<'a> {
    let buttons = 78.;
    let mut rows = column![].width(Fill);
    for (i, item) in items.iter().enumerate() {
        let chosen = selected == Some(i);
        rows = rows.push(
            super::super::widgets::control(
                container(label(item.clone()).wrapping(text::Wrapping::None))
                    .clip(true)
                    .padding([3, 7])
                    .width(Fill),
                list(
                    host,
                    target,
                    ListEvent::Select(if chosen { None } else { Some(i) }),
                ),
                if chosen {
                    super::super::widgets::SELECTED
                } else {
                    super::super::widgets::WHITE
                },
            )
            .padding(0)
            .width(Fill),
        );
    }
    let valid_sel = selected.filter(|&i| i < items.len());
    column![
        row![
            column![
                small("Paste", paste_list_clipboard(host, target), buttons),
                small("Load...", list(host, target, ListEvent::Load), buttons),
                small_maybe(
                    "Remove",
                    valid_sel.map(|_| list(host, target, ListEvent::Remove)),
                    buttons,
                ),
                small("Clear", list(host, target, ListEvent::Clear), buttons),
            ]
            .spacing(5),
            box_area(scrollable(rows).height(Fill), 150),
        ]
        .spacing(6),
        row![
            small("Add", list(host, target, ListEvent::Add), buttons),
            field("Enter a new item", entry, move |v| list(
                host,
                target,
                ListEvent::Entry(v)
            ))
            .on_submit(list(host, target, ListEvent::Add))
            .width(Fill),
        ]
        .spacing(6),
    ]
    .spacing(7)
    .into()
}

fn paste_list_clipboard(host: Host, target: ListTarget) -> M {
    list(host, target, ListEvent::PasteRequest)
}

impl RuleDraft {
    /// Seed the dialog from the rule it edits, populating only that kind's
    /// fields so switching kinds never leaks another kind's values.
    pub fn from_rule(
        rule: &kibo::intruder::payload_processor::ProcessingRule,
        index: usize,
    ) -> Self {
        use kibo::intruder::payload_processor::RuleKind;
        let mut draft = Self {
            editing: Some(index),
            kind: Some(
                RuleKind::ALL
                    .iter()
                    .position(|k| *k == rule.kind)
                    .unwrap_or(0),
            ),
            ..Self::default()
        };
        match rule.kind {
            RuleKind::Prefix => draft.prefix = rule.a.clone(),
            RuleKind::Suffix => draft.suffix = rule.a.clone(),
            RuleKind::MatchReplace => {
                draft.match_regex = rule.a.clone();
                draft.replace_with = rule.b.clone();
            }
            RuleKind::Substring => {
                draft.from = rule.from.to_string();
                draft.length = rule.length.to_string();
            }
            RuleKind::ReverseSubstring => {
                draft.rfrom = rule.from.to_string();
                draft.rlength = rule.length.to_string();
            }
            RuleKind::Case => {
                draft.case = kibo::intruder::payload_rules::case_index(&rule.a).unwrap_or(0);
            }
            RuleKind::Encode => {
                draft.encode = ENCODINGS.iter().position(|c| *c == rule.a).unwrap_or(0);
            }
            RuleKind::Decode => {
                draft.decode = DECODINGS.iter().position(|c| *c == rule.a).unwrap_or(0);
            }
            RuleKind::Hash => {
                draft.hash = HASHES.iter().position(|c| *c == rule.a).unwrap_or(0);
            }
            RuleKind::Raw => {
                draft.raw = RAW_MODES.iter().position(|c| *c == rule.a).unwrap_or(0);
            }
            RuleKind::Skip => draft.skip_regex = rule.a.clone(),
            RuleKind::Base => draft.base_placeholder = rule.a.clone(),
            RuleKind::Collaborator => {
                draft.collab_regex = rule.a.clone();
                draft.location = rule.location;
            }
        }
        draft
    }

    /// Build the rule the dialog's fields describe, or `None` if no rule type was chosen yet.
    pub fn to_rule(&self) -> Option<kibo::intruder::payload_processor::ProcessingRule> {
        use kibo::intruder::payload_processor::RuleKind;
        let kind = self.kind.and_then(|i| RuleKind::ALL.get(i).copied())?;
        let number = |text: &str| {
            text.trim()
                .parse::<i64>()
                .ok()
                .map(|n| n.max(0) as usize)
                .unwrap_or(0)
        };
        let (a, b, from, length) = match kind {
            RuleKind::Prefix => (self.prefix.clone(), String::new(), 0, 0),
            RuleKind::Suffix => (self.suffix.clone(), String::new(), 0, 0),
            RuleKind::MatchReplace => (self.match_regex.clone(), self.replace_with.clone(), 0, 0),
            RuleKind::Substring => (
                String::new(),
                String::new(),
                number(&self.from),
                number(&self.length),
            ),
            RuleKind::ReverseSubstring => (
                String::new(),
                String::new(),
                number(&self.rfrom),
                number(&self.rlength),
            ),
            RuleKind::Case => (
                CASES
                    .get(self.case)
                    .map_or_else(String::new, |s| (*s).to_owned()),
                String::new(),
                0,
                0,
            ),
            RuleKind::Encode => (
                ENCODINGS
                    .get(self.encode)
                    .map_or_else(String::new, |s| (*s).to_owned()),
                String::new(),
                0,
                0,
            ),
            RuleKind::Decode => (
                DECODINGS
                    .get(self.decode)
                    .map_or_else(String::new, |s| (*s).to_owned()),
                String::new(),
                0,
                0,
            ),
            RuleKind::Hash => (
                HASHES
                    .get(self.hash)
                    .map_or_else(String::new, |s| (*s).to_owned()),
                String::new(),
                0,
                0,
            ),
            RuleKind::Raw => (
                RAW_MODES
                    .get(self.raw)
                    .map_or_else(String::new, |s| (*s).to_owned()),
                String::new(),
                0,
                0,
            ),
            RuleKind::Skip => (self.skip_regex.clone(), String::new(), 0, 0),
            RuleKind::Base => (self.base_placeholder.clone(), String::new(), 0, 0),
            RuleKind::Collaborator => (self.collab_regex.clone(), String::new(), 0, 0),
        };
        Some(kibo::intruder::payload_processor::ProcessingRule {
            enabled: true,
            kind,
            a,
            b,
            from,
            length,
            location: self.location,
        })
    }
}

impl ExtractDraft {
    pub fn from_rule(rule: &ExtractRule, index: usize) -> Self {
        Self {
            editing: Some(index),
            name: rule.name.clone(),
            start: rule.start_after.clone(),
            end: rule.end_at.clone(),
            regex: rule.regex.clone(),
            case: rule.case_sensitive,
            no_headers: rule.exclude_headers,
        }
    }

    /// A rule needs a start expression or a regex (matching `.isEmpty()`,
    /// so whitespace delimiters are allowed); without either it is dropped.
    pub fn to_rule(&self) -> Option<ExtractRule> {
        if self.start.is_empty() && self.regex.is_empty() {
            return None;
        }
        Some(ExtractRule {
            name: self.name.trim().to_owned(),
            start_after: self.start.clone(),
            end_at: self.end.clone(),
            regex: self.regex.clone(),
            case_sensitive: self.case,
            exclude_headers: self.no_headers,
            max_length: 0,
        })
    }
}

// ---------------------------------------------------------------- shared model edits

use kibo::intruder::payloads_panel::MAX_SETS;

type Tab = kibo::intruder::intruder_tool::AttackTab;

/// Edit the active payload set of `tab`, the way the payloads pane's controls
/// do. Returns true when the custom iterator's editor needs reloading.
pub fn apply_pay(
    dir: &str,
    tab: &mut Tab,
    ui: &mut PanelUi,
    dialogs: &mut PanelDialogs,
    edit: PayEdit,
) -> bool {
    let set_index = tab.payloads.selected_set;
    let mut iterator_changed = false;
    macro_rules! set {
        () => {
            &mut tab.payloads.sets[set_index.min(MAX_SETS - 1)]
        };
    }
    match edit {
        PayEdit::ChooseSet(i) => {
            tab.payloads.selected_set = i.min(MAX_SETS - 1);
            ui.set_menu_open = false;
            ui.type_menu_open = false;
            ui.from_list_open = false;
            ui.list_selected = None;
            ui.subst_selected = None;
            ui.rule_selected = None;
            iterator_changed = true;
        }
        PayEdit::SetMenu(open) => ui.set_menu_open = open,
        PayEdit::TypeMenu(open) => ui.type_menu_open = open,
        PayEdit::Type(t) => {
            let next = t.min(11);
            set!().selected = next;
            ui.type_menu_open = false;
            ui.from_list_open = false;
            if next == 8 {
                iterator_changed = true;
            }
        }
        PayEdit::FromListMenu(open) => ui.from_list_open = open,
        PayEdit::ToggleFold(section) => match section {
            0 => ui.fold_config = !ui.fold_config,
            1 => ui.fold_processing = !ui.fold_processing,
            _ => ui.fold_encoding = !ui.fold_encoding,
        },
        PayEdit::SimpleEntry(text) => set!().simple.entry_text = text,
        PayEdit::SimpleAdd => {
            let simple = &mut set!().simple;
            let entry = simple.entry_text.clone();
            if !entry.is_empty() {
                simple.add_item(entry);
                simple.entry_text.clear();
            }
        }
        PayEdit::SimpleRemove => {
            if let Some(i) = ui.list_selected.take() {
                let simple = &mut set!().simple;
                if i < simple.items.len() {
                    simple.items.remove(i);
                }
            }
        }
        PayEdit::SimpleClear => {
            set!().simple.clear();
            ui.list_selected = None;
        }
        PayEdit::SimpleDedupe => {
            let simple = &mut set!().simple;
            simple.deduplicate();
            if ui.list_selected.is_some_and(|i| i >= simple.items.len()) {
                ui.list_selected = None;
            }
        }
        PayEdit::SimplePasteRequest => {}
        PayEdit::SimplePaste(text) => {
            set!()
                .simple
                .load_from_lines(text.split("\r\n").flat_map(|part| part.split(['\r', '\n'])));
        }
        PayEdit::SimpleLoad => {}
        PayEdit::SimpleLoaded(Ok(lines)) => {
            let simple = &mut set!().simple;
            simple.apply_loaded_lines(lines);
            if ui.list_selected.is_some_and(|i| i >= simple.items.len()) {
                ui.list_selected = None;
            }
        }
        PayEdit::SimpleLoaded(Err(err)) => {
            set!().simple.note = err;
        }
        PayEdit::SelectItem(i) => ui.list_selected = i,
        PayEdit::SimpleFromList(row) => {
            ui.from_list_open = false;
            let offered = list_choices::offered(
                (!dir.is_empty()).then(|| std::path::Path::new(dir)),
                SqlCatalogue::standard(),
            );
            if let Some(choice) = offered.get(row) {
                if let Err(err) = set!().simple.apply_choice(choice, usize::MAX) {
                    set!().simple.note = err;
                }
            }
        }
        PayEdit::RuntimePick => {}
        PayEdit::RuntimeLoaded(runtime_file) => set!().runtime_file = runtime_file,
        PayEdit::NumbersFrom(v) => set!().numbers.from_text = v,
        PayEdit::NumbersTo(v) => set!().numbers.to_text = v,
        PayEdit::NumbersStep(v) => set!().numbers.step_text = v,
        PayEdit::NumbersRandom(v) => set!().numbers.random = v,
        PayEdit::NumbersHex(v) => set!().numbers.hex = v,
        PayEdit::DatesFrom(v) => set!().dates.from = v,
        PayEdit::DatesTo(v) => set!().dates.to = v,
        PayEdit::DatesStep(v) => set!().dates.step_text = v,
        PayEdit::DatesUnit(v) => {
            set!().dates.unit = kibo::intruder::dates_generator::DateStepUnit::ALL[v.min(3)];
            ui.unit_menu_open = false;
        }
        PayEdit::UnitMenu(open) => ui.unit_menu_open = open,
        PayEdit::DatesPattern(v) => set!().dates.pattern = v,
        PayEdit::BruteCharset(v) => set!().brute_forcer.charset = v,
        PayEdit::BruteMin(v) => set!().brute_forcer.min_len_text = v,
        PayEdit::BruteMax(v) => set!().brute_forcer.max_len_text = v,
        PayEdit::NullIndefinite(v) => set!().null_payloads.indefinite = v,
        PayEdit::NullCount(v) => set!().null_payloads.count_text = v,
        PayEdit::SubstSelect(i) => ui.subst_selected = i,
        PayEdit::SubstDialogOpen(i) => {
            let rules = &tab.payloads.sets[set_index.min(MAX_SETS - 1)]
                .character_substitution
                .rules;
            dialogs.subst = Some(match i {
                Some(index) => {
                    let (from, to) = rules.get(index).cloned().unwrap_or_default();
                    SubstDraft {
                        editing: Some(index),
                        from,
                        to,
                    }
                }
                None => SubstDraft::default(),
            });
        }
        PayEdit::SubstField(field) => {
            if let Some(draft) = &mut dialogs.subst {
                match field {
                    SubstField::From(v) => draft.from = v,
                    SubstField::To(v) => draft.to = v,
                }
            }
        }
        PayEdit::SubstRemove => {
            if let Some(i) = ui.subst_selected.take() {
                let rules = &mut set!().character_substitution.rules;
                if i < rules.len() {
                    rules.remove(i);
                }
            }
        }
        PayEdit::SubstClear => {
            set!().character_substitution.rules.clear();
            ui.subst_selected = None;
        }
        PayEdit::SubstOk => {
            if let Some(draft) = dialogs.subst.take()
                && !draft.from.is_empty()
                && !draft.to.is_empty()
            {
                let rules = &mut set!().character_substitution.rules;
                match draft.editing {
                    Some(i) if i < rules.len() => rules[i] = (draft.from, draft.to),
                    _ => rules.push((draft.from, draft.to)),
                }
            }
        }
        PayEdit::SubstCancel => dialogs.subst = None,
        PayEdit::Case(i, v) => {
            let case = &mut set!().case_substitution;
            match i {
                0 => case.no_change = v,
                1 => case.lower = v,
                2 => case.upper = v,
                3 => case.proper_first = v,
                _ => case.proper_words = v,
            }
        }
        PayEdit::IteratorPosition(i) => {
            set!().custom_iterator.active_position = i.min(7);
            ui.iterator_menu_open = false;
            iterator_changed = true;
        }
        PayEdit::IteratorMenu(open) => ui.iterator_menu_open = open,
        PayEdit::IteratorSeparator(v) => {
            let set = set!();
            let position = set.custom_iterator.active_position.min(7);
            set.custom_iterator.separators[position] = v;
        }
        PayEdit::BlocksBase(v) => set!().character_blocks.base = v,
        PayEdit::BlocksMin(v) => set!().character_blocks.min_text = v,
        PayEdit::BlocksMax(v) => set!().character_blocks.max_text = v,
        PayEdit::BlocksStep(v) => set!().character_blocks.step_text = v,
        PayEdit::FrobberFromString(v) => set!().character_frobber.from_string = v,
        PayEdit::FrobberLiteral(v) => set!().character_frobber.literal = v,
        PayEdit::BitFromString(v) => set!().bit_flipper.from_string = v,
        PayEdit::BitLiteral(v) => set!().bit_flipper.literal = v,
        PayEdit::BitHex(v) => set!().bit_flipper.as_hex = v,
        PayEdit::BitToggle(i, v) => set!().bit_flipper.bits[i.min(7)] = v,
        PayEdit::RuleSelect(i) => ui.rule_selected = i,
        PayEdit::RuleToggle(i, v) => {
            if let Some(rule) = set!().processor.rules.get_mut(i) {
                rule.enabled = v;
            }
        }
        PayEdit::RuleToggleAll => {
            let set = set!();
            let on = set.processor.rules.iter().any(|r| !r.enabled);
            for rule in &mut set.processor.rules {
                rule.enabled = on;
            }
        }
        PayEdit::Encoding(v) => set!().processor.encode_enabled = v,
        PayEdit::UrlChars(v) => set!().processor.url_chars = v,
    }
    iterator_changed
}

/// Answer one payload processing rule event against `tab`.
pub fn apply_rules(tab: &mut Tab, ui: &mut PanelUi, dialogs: &mut PanelDialogs, event: RuleEvent) {
    let set_index = tab.payloads.selected_set;
    macro_rules! rules {
        () => {
            &mut tab.payloads.sets[set_index.min(MAX_SETS - 1)]
                .processor
                .rules
        };
    }
    match event {
        RuleEvent::Add => dialogs.rule = Some(RuleDraft::default()),
        RuleEvent::Edit => {
            if let Some(i) = ui.rule_selected {
                let set = &tab.payloads.sets[set_index.min(MAX_SETS - 1)];
                if let Some(rule) = set.processor.rules.get(i) {
                    dialogs.rule = Some(RuleDraft::from_rule(rule, i));
                }
            }
        }
        RuleEvent::Remove => {
            if let Some(i) = ui.rule_selected.take() {
                let rules = rules!();
                if i < rules.len() {
                    rules.remove(i);
                }
            }
        }
        RuleEvent::Up | RuleEvent::Down => {
            let delta = if matches!(event, RuleEvent::Up) {
                -1isize
            } else {
                1
            };
            if let Some(i) = ui.rule_selected {
                let rules = rules!();
                let to = i as isize + delta;
                if i < rules.len() && to >= 0 && to < rules.len() as isize {
                    rules.swap(i, to as usize);
                    ui.rule_selected = Some(to as usize);
                }
            }
        }
        RuleEvent::KindMenu(open) => {
            if let Some(draft) = &mut dialogs.rule {
                draft.kind_menu_open = open;
            }
        }
        RuleEvent::Kind(i) => {
            if let Some(draft) = &mut dialogs.rule {
                draft.kind = Some(i);
                draft.kind_menu_open = false;
            }
        }
        RuleEvent::DialogField(field) => {
            if let Some(draft) = &mut dialogs.rule {
                match field {
                    RuleField::Prefix(v) => draft.prefix = v,
                    RuleField::Suffix(v) => draft.suffix = v,
                    RuleField::MatchRegex(v) => draft.match_regex = v,
                    RuleField::ReplaceWith(v) => draft.replace_with = v,
                    RuleField::From(v) => draft.from = v,
                    RuleField::Length(v) => draft.length = v,
                    RuleField::RevFrom(v) => draft.rfrom = v,
                    RuleField::RevLength(v) => draft.rlength = v,
                    RuleField::SkipRegex(v) => draft.skip_regex = v,
                    RuleField::BasePlaceholder(v) => draft.base_placeholder = v,
                    RuleField::CollabRegex(v) => draft.collab_regex = v,
                    RuleField::Case(v) => draft.case = v,
                    RuleField::Encode(v) => draft.encode = v,
                    RuleField::Decode(v) => draft.decode = v,
                    RuleField::Hash(v) => draft.hash = v,
                    RuleField::Raw(v) => draft.raw = v,
                    RuleField::Location(v) => draft.location = v,
                }
            }
        }
        RuleEvent::DialogOk => {
            if let Some(draft) = dialogs.rule.as_ref()
                && let Some(built) = draft.to_rule()
            {
                let editing = draft.editing;
                dialogs.rule = None;
                if let Some(index) = editing {
                    let rules = rules!();
                    if let Some(existing) = rules.get_mut(index) {
                        let enabled = existing.enabled;
                        *existing = built;
                        existing.enabled = enabled;
                    }
                } else {
                    rules!().push(built);
                }
            }
        }
        RuleEvent::DialogCancel => dialogs.rule = None,
    }
}

/// Answer one grep - extract event against `tab`'s settings pane.
pub fn apply_extract(
    tab: &mut Tab,
    ui: &mut PanelUi,
    dialogs: &mut PanelDialogs,
    event: ExtractEvent,
) {
    match event {
        ExtractEvent::Add => dialogs.extract = Some(ExtractDraft::default()),
        ExtractEvent::Edit => {
            if let Some(i) = ui.extract_selected {
                if let Some(rule) = tab.options.extracts.get(i) {
                    dialogs.extract = Some(ExtractDraft::from_rule(rule, i));
                }
            }
        }
        ExtractEvent::EditRow(i) => {
            ui.extract_selected = Some(i);
            if let Some(rule) = tab.options.extracts.get(i) {
                dialogs.extract = Some(ExtractDraft::from_rule(rule, i));
            }
        }
        ExtractEvent::Remove => {
            if let Some(i) = ui.extract_selected.take() {
                let extracts = &mut tab.options.extracts;
                if i < extracts.len() {
                    extracts.remove(i);
                }
            }
        }
        ExtractEvent::Up | ExtractEvent::Down => {
            let delta = if matches!(event, ExtractEvent::Up) {
                -1isize
            } else {
                1
            };
            if let Some(i) = ui.extract_selected {
                let extracts = &mut tab.options.extracts;
                let to = i as isize + delta;
                if i < extracts.len() && to >= 0 && to < extracts.len() as isize {
                    extracts.swap(i, to as usize);
                    ui.extract_selected = Some(to as usize);
                }
            }
        }
        ExtractEvent::Duplicate => {
            if let Some(i) = ui.extract_selected {
                let extracts = &mut tab.options.extracts;
                if i < extracts.len() {
                    let copy = extracts[i].clone();
                    extracts.insert(i + 1, copy);
                    ui.extract_selected = Some(i + 1);
                }
            }
        }
        ExtractEvent::Clear => {
            tab.options.extracts.clear();
            ui.extract_selected = None;
        }
        ExtractEvent::Select(i) => ui.extract_selected = i,
        ExtractEvent::Field(field) => {
            if let Some(draft) = &mut dialogs.extract {
                match field {
                    ExtractField::Name(v) => draft.name = v,
                    ExtractField::Start(v) => draft.start = v,
                    ExtractField::End(v) => draft.end = v,
                    ExtractField::Regex(v) => draft.regex = v,
                    ExtractField::Case(v) => draft.case = v,
                    ExtractField::NoHeaders(v) => draft.no_headers = v,
                }
            }
        }
        ExtractEvent::Ok => {
            if let Some(draft) = dialogs.extract.take()
                && let Some(rule) = draft.to_rule()
            {
                let extracts = &mut tab.options.extracts;
                match draft.editing {
                    Some(i) if i < extracts.len() => extracts[i] = rule,
                    _ => extracts.push(rule),
                }
                tab.options.extract_enabled = true;
            }
        }
        ExtractEvent::Cancel => dialogs.extract = None,
    }
}

/// Answer one expression list event against `tab`'s settings pane.
pub fn apply_list(tab: &mut Tab, ui: &mut PanelUi, target: ListTarget, event: ListEvent) {
    macro_rules! list {
        () => {
            match target {
                ListTarget::Pause => &mut tab.options.pause_expressions,
                ListTarget::Match => &mut tab.options.grep_expressions,
            }
        };
    }
    match event {
        ListEvent::Entry(v) => match target {
            ListTarget::Pause => ui.pause_entry = v,
            ListTarget::Match => ui.match_entry = v,
        },
        ListEvent::Add => {
            let entry = match target {
                ListTarget::Pause => &mut ui.pause_entry,
                ListTarget::Match => &mut ui.match_entry,
            };
            let text = entry.trim().to_owned();
            if !text.is_empty() {
                list!().push(text);
                *entry = String::new();
            }
        }
        ListEvent::PasteRequest => {}
        ListEvent::Paste(text) => {
            for line in text.split(['\r', '\n']).filter(|l| !l.is_empty()) {
                list!().push(line.to_owned());
            }
        }
        ListEvent::Select(i) => match target {
            ListTarget::Pause => ui.pause_selected = i,
            ListTarget::Match => ui.match_selected = i,
        },
        ListEvent::Remove => {
            let selected = match target {
                ListTarget::Pause => ui.pause_selected.take(),
                ListTarget::Match => ui.match_selected.take(),
            };
            if let Some(i) = selected {
                let list = list!();
                if i < list.len() {
                    list.remove(i);
                }
            }
        }
        ListEvent::Clear => {
            list!().clear();
            match target {
                ListTarget::Pause => ui.pause_selected = None,
                ListTarget::Match => ui.match_selected = None,
            }
        }
        ListEvent::Load => {}
        ListEvent::Loaded(Ok(lines)) => {
            for line in lines.into_iter().filter(|l| !l.is_empty()) {
                list!().push(line);
            }
        }
        ListEvent::Loaded(Err(_)) => {}
    }
}

/// Answer one resource pool event against `tab`'s pool choice.
/// Editing any new-pool control selects `"Create new resource pool"`, matching `ResourcePoolPanel`.
pub fn apply_pool(tab: &mut Tab, ui: &mut PanelUi, event: PoolEvent) {
    let choice = &mut tab.pool;
    match event {
        PoolEvent::UseExisting(v) => choice.use_existing = v,
        PoolEvent::Choose(name) => {
            choice.use_existing = true;
            choice.existing = name;
        }
        PoolEvent::NewName(v) => {
            choice.use_existing = false;
            choice.new_pool.name = v;
        }
        PoolEvent::NewLimit(v) => {
            choice.use_existing = false;
            choice.new_pool.limit_concurrent = v;
        }
        PoolEvent::NewConcurrent(v) => {
            choice.use_existing = false;
            let trimmed = v.trim();
            if trimmed.is_empty() {
                choice.new_pool.set_concurrent(0);
            } else if let Ok(n) = trimmed.parse::<u32>() {
                choice.new_pool.set_concurrent(n);
            }
        }
        PoolEvent::NewDelay(v) => {
            choice.use_existing = false;
            choice.new_pool.delay_on = v;
        }
        PoolEvent::NewDelayMs(v) => {
            choice.use_existing = false;
            let trimmed = v.trim();
            if trimmed.is_empty() {
                choice.new_pool.set_delay_ms(0);
            } else if let Ok(n) = trimmed.parse::<u32>() {
                choice.new_pool.set_delay_ms(n);
            }
        }
        PoolEvent::NewDelayMode(mode) => {
            choice.use_existing = false;
            choice.new_pool.delay_mode = mode;
        }
        PoolEvent::NewIncrementMs(v) => {
            choice.use_existing = false;
            let trimmed = v.trim();
            if trimmed.is_empty() {
                choice.new_pool.set_increment_ms(0);
            } else if let Ok(n) = trimmed.parse::<u32>() {
                choice.new_pool.set_increment_ms(n);
            }
        }
        PoolEvent::NewThrottle(v) => {
            choice.use_existing = false;
            choice.new_pool.throttle_on = v;
        }
        PoolEvent::NewThrottle429(v) => {
            choice.use_existing = false;
            choice.new_pool.throttle_429 = v;
        }
        PoolEvent::NewThrottle503(v) => {
            choice.use_existing = false;
            choice.new_pool.throttle_503 = v;
        }
        PoolEvent::NewThrottleOtherToggle(v) => {
            choice.use_existing = false;
            ui.pool_other_on = v;
            if !v {
                choice.new_pool.throttle_other.clear();
            }
        }
        PoolEvent::NewThrottleOther(v) => {
            choice.use_existing = false;
            ui.pool_other_on = true;
            choice.new_pool.throttle_other = v;
        }
    }
}

/// Answer one settings edit against `tab`'s options pane.
pub fn apply_settings(tab: &mut Tab, ui: &mut PanelUi, edit: SettingsEdit) {
    let options = &mut tab.options;
    match edit {
        SettingsEdit::SaveToProject(v) => options.save_to_project = v,
        SettingsEdit::UpdateLength(v) => options.update_content_length = v,
        SettingsEdit::ConnectionHeader(v) => options.set_connection_header = v,
        SettingsEdit::Retries(v) => options.retries_text = v,
        SettingsEdit::RetryPause(v) => options.retry_pause_text = v,
        SettingsEdit::StoreRequests(v) => options.store_requests = v,
        SettingsEdit::StoreResponses(v) => options.store_responses = v,
        SettingsEdit::StoreFullPayloads(v) => options.store_full_payloads = v,
        SettingsEdit::Baseline(v) => options.baseline_request = v,
        SettingsEdit::Dos(v) => options.dos_mode = v,
        SettingsEdit::AutoPause(v) => options.auto_pause = v,
        SettingsEdit::PauseMissing(v) => options.pause_on_missing = v,
        SettingsEdit::PauseRegex(v) => options.pause_regex = v,
        SettingsEdit::PauseCase(v) => options.pause_case_sensitive = v,
        SettingsEdit::FlagMatches(v) => options.flag_matches = v,
        SettingsEdit::MatchRegex(v) => options.match_regex = v,
        SettingsEdit::MatchCase(v) => options.match_case_sensitive = v,
        SettingsEdit::MatchNoHeaders(v) => options.match_exclude_headers = v,
        SettingsEdit::ExtractOn(v) => options.extract_enabled = v,
        SettingsEdit::ExtractMax(v) => options.extract_max_text = v,
        SettingsEdit::PayloadGrep(v) => options.payload_grep_enabled = v,
        SettingsEdit::PayloadCase(v) => options.payload_case_sensitive = v,
        SettingsEdit::PayloadNoHeaders(v) => options.payload_exclude_headers = v,
        SettingsEdit::PayloadPreEncoded(v) => options.payload_pre_encoded = v,
        SettingsEdit::Redirect(i) => {
            options.redirects = ["never", "onsite", "inscope", "always"][i.min(3)].to_owned();
        }
        SettingsEdit::RedirectCookies(v) => options.cookies_in_redirects = v,
        SettingsEdit::H1Override(v) => options.h1_override = v,
        SettingsEdit::H1Reuse(v) => options.h1_reuse = v,
        SettingsEdit::H2Override(v) => options.h2_override = v,
        SettingsEdit::H2Default(v) => options.h2_default = v,
        SettingsEdit::ResetSection(section) => match section {
            OptionsSection::Save => options.reset_save(),
            OptionsSection::Headers => options.reset_headers(),
            OptionsSection::Errors => options.reset_errors(),
            OptionsSection::Results => options.reset_results(),
            OptionsSection::AutoPause => {
                options.reset_auto_pause();
                ui.pause_selected = None;
                ui.pause_entry.clear();
            }
            OptionsSection::GrepMatch => {
                options.reset_grep_match();
                ui.match_selected = None;
                ui.match_entry.clear();
            }
            OptionsSection::GrepExtract => {
                options.reset_grep_extract();
                ui.extract_selected = None;
            }
            OptionsSection::GrepPayloads => options.reset_grep_payloads(),
            OptionsSection::Redirects => options.reset_redirects(),
            OptionsSection::H1Reuse => options.reset_h1(),
            OptionsSection::H2Version => options.reset_h2(),
        },
    }
}

/// Produce an asynchronous clipboard or file-picker task for a `PayEdit` that
/// needs host I/O (clipboard paste, simple-list file load, runtime-file pick).
pub fn async_pay_task(host: Host, edit: &PayEdit) -> Option<iced::Task<M>> {
    match edit {
        PayEdit::SimplePasteRequest => Some(
            iced::clipboard::read()
                .map(move |text| pay(host, PayEdit::SimplePaste(text.unwrap_or_default()))),
        ),
        PayEdit::SimpleLoad => Some(iced::Task::perform(
            async move {
                let picked = rfd::AsyncFileDialog::new()
                    .set_title("Load payload list")
                    .pick_file()
                    .await
                    .map(|f| f.path().to_owned());
                let Some(path) = picked else {
                    return None;
                };
                Some(
                    crate::workers::run(move || {
                        kibo::intruder::simple_list_generator::read_payload_file(&path)
                    })
                    .await,
                )
            },
            move |outcome| match outcome {
                Some(Ok(res)) => pay(host, PayEdit::SimpleLoaded(res)),
                Some(Err(err)) => pay(host, PayEdit::SimpleLoaded(Err(err.to_string()))),
                None => M::Ignore,
            },
        )),
        PayEdit::RuntimePick => {
            Some(iced::Task::perform(
                async move {
                    let picked = rfd::AsyncFileDialog::new()
                        .set_title("Select runtime payload file")
                        .pick_file()
                        .await
                        .map(|f| f.path().to_owned());
                    let Some(path) = picked else {
                        return None;
                    };
                    Some(
                    crate::workers::run(move || {
                        kibo::intruder::runtime_file_generator::RuntimeFileGenerator::inspect_file(path)
                    })
                    .await,
                )
                },
                move |outcome| match outcome {
                    Some(Ok(rf)) => pay(host, PayEdit::RuntimeLoaded(rf)),
                    Some(Err(err)) => pay(
                        host,
                        PayEdit::RuntimeLoaded(
                            kibo::intruder::runtime_file_generator::RuntimeFileGenerator {
                                path: None,
                                line_count: None,
                                status: err.to_owned(),
                            },
                        ),
                    ),
                    None => M::Ignore,
                },
            ))
        }
        _ => None,
    }
}

/// Produce an asynchronous clipboard or file-picker task for a `ListEvent`
/// (Paste / Load expressions into Grep - Match or Auto-pause lists).
pub fn async_list_task(host: Host, target: ListTarget, event: &ListEvent) -> Option<iced::Task<M>> {
    match event {
        ListEvent::PasteRequest => Some(
            iced::clipboard::read()
                .map(move |text| list(host, target, ListEvent::Paste(text.unwrap_or_default()))),
        ),
        ListEvent::Load => Some(iced::Task::perform(
            async move {
                let picked = rfd::AsyncFileDialog::new()
                    .set_title("Load expressions from file")
                    .pick_file()
                    .await
                    .map(|f| f.path().to_owned());
                let Some(path) = picked else {
                    return None;
                };
                Some(
                    crate::workers::run(move || {
                        kibo::intruder::simple_list_generator::read_payload_file(&path)
                    })
                    .await,
                )
            },
            move |outcome| match outcome {
                Some(Ok(res)) => list(host, target, ListEvent::Loaded(res)),
                Some(Err(err)) => list(host, target, ListEvent::Loaded(Err(err.to_owned()))),
                None => M::Ignore,
            },
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kibo::intruder::intruder_tool::AttackTab;
    use kibo::intruder::payload_processor::RuleKind;

    #[test]
    fn rule_draft_isolates_fields_by_kind_and_blocks_ok_without_kind() {
        let mut tab = AttackTab::new("1");
        let mut ui = PanelUi::default();
        let mut dialogs = PanelDialogs::default();

        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::Add);
        let draft = dialogs.rule.as_ref().unwrap();
        assert!(draft.kind.is_none());
        assert!(draft.location);
        assert_eq!(draft.base_placeholder, "{base}");
        assert_eq!(draft.collab_regex, "\\{domain\\}");
        assert!(draft.to_rule().is_none());

        // OK before selecting a rule kind does not close or add anything.
        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::DialogOk);
        assert!(dialogs.rule.is_some());
        assert!(tab.payloads.sets[0].processor.rules.is_empty());

        // Pick Prefix, type value, switch to Suffix, type separate value, switch back.
        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::Kind(0));
        apply_rules(
            &mut tab,
            &mut ui,
            &mut dialogs,
            RuleEvent::DialogField(RuleField::Prefix("pre_".into())),
        );
        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::Kind(1));
        apply_rules(
            &mut tab,
            &mut ui,
            &mut dialogs,
            RuleEvent::DialogField(RuleField::Suffix("_suf".into())),
        );
        assert_eq!(dialogs.rule.as_ref().unwrap().prefix, "pre_");
        assert_eq!(dialogs.rule.as_ref().unwrap().suffix, "_suf");

        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::DialogOk);
        assert!(dialogs.rule.is_none());
        assert_eq!(tab.payloads.sets[0].processor.rules.len(), 1);
        assert_eq!(
            tab.payloads.sets[0].processor.rules[0].kind,
            RuleKind::Suffix
        );
        assert_eq!(tab.payloads.sets[0].processor.rules[0].a, "_suf");
    }

    #[test]
    fn pool_edits_switch_to_new_pool_and_support_random_and_throttle() {
        let mut tab = AttackTab::new("1");
        let mut ui = PanelUi::default();
        assert!(tab.pool.use_existing);

        apply_pool(&mut tab, &mut ui, PoolEvent::NewDelay(true));
        assert!(!tab.pool.use_existing);
        apply_pool(
            &mut tab,
            &mut ui,
            PoolEvent::NewDelayMode(DelayMode::Random),
        );
        assert_eq!(tab.pool.new_pool.delay_mode, DelayMode::Random);
        assert_eq!(tab.pool.new_pool.random_delay_text(), "Yes");

        apply_pool(&mut tab, &mut ui, PoolEvent::NewThrottle(true));
        apply_pool(&mut tab, &mut ui, PoolEvent::NewThrottle503(true));
        apply_pool(
            &mut tab,
            &mut ui,
            PoolEvent::NewThrottleOther("504,505".into()),
        );
        assert!(tab.pool.new_pool.throttle_on);
        assert!(tab.pool.new_pool.throttle_503);
        assert_eq!(tab.pool.new_pool.throttle_other, "504,505");
        assert!(ui.pool_other_on);

        apply_pool(&mut tab, &mut ui, PoolEvent::NewThrottleOtherToggle(false));
        assert!(!ui.pool_other_on);
        assert!(tab.pool.new_pool.throttle_other.is_empty());
    }

    #[test]
    fn settings_section_resets_and_extract_whitespace_delimiter_match_rust() {
        let mut tab = AttackTab::new("1");
        let mut ui = PanelUi::default();
        let mut dialogs = PanelDialogs::default();

        apply_settings(&mut tab, &mut ui, SettingsEdit::Retries("9".into()));
        apply_settings(&mut tab, &mut ui, SettingsEdit::H1Override(false));
        apply_settings(
            &mut tab,
            &mut ui,
            SettingsEdit::ResetSection(OptionsSection::Errors),
        );
        assert_eq!(tab.options.retries_text, "3");
        assert!(!tab.options.h1_override);
        apply_settings(
            &mut tab,
            &mut ui,
            SettingsEdit::ResetSection(OptionsSection::H1Reuse),
        );
        assert!(tab.options.h1_override);

        // Extract dialog accepts whitespace-only start expression and enables extract on edit too.
        apply_extract(&mut tab, &mut ui, &mut dialogs, ExtractEvent::Add);
        apply_extract(
            &mut tab,
            &mut ui,
            &mut dialogs,
            ExtractEvent::Field(ExtractField::Start(" ".into())),
        );
        apply_extract(&mut tab, &mut ui, &mut dialogs, ExtractEvent::Ok);
        assert_eq!(tab.options.extracts.len(), 1);
        assert!(tab.options.extract_enabled);

        tab.options.extract_enabled = false;
        apply_extract(&mut tab, &mut ui, &mut dialogs, ExtractEvent::EditRow(0));
        apply_extract(&mut tab, &mut ui, &mut dialogs, ExtractEvent::Ok);
        assert!(tab.options.extract_enabled);
    }

    #[test]
    fn simple_list_paste_preserves_empty_lines_and_clear_clears_note() {
        let mut tab = AttackTab::new("1");
        let mut ui = PanelUi::default();
        let mut dialogs = PanelDialogs::default();
        tab.payloads.sets[0].simple.note = "Loaded from list".into();
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::SimplePaste("a\r\n\r\nb".into()),
        );
        assert_eq!(tab.payloads.sets[0].simple.items, vec!["a", "", "b"]);
        apply_pay("", &mut tab, &mut ui, &mut dialogs, PayEdit::SimpleClear);
        assert!(tab.payloads.sets[0].simple.items.is_empty());
        assert!(tab.payloads.sets[0].simple.note.is_empty());
    }

    #[test]
    fn katalog_load_unicode_crlf_dedupe_runtime_and_per_set_isolation() {
        use kibo::intruder::payload_generator::PayloadGenerator;
        let dir = std::env::temp_dir().join(format!(
            "kibo-katalog-ui-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let list_path = dir.join("colors-unicode.txt");
        // UTF-8 BOM + CRLF + duplicate + Unicode + trailing newline
        let mut raw = vec![0xEF, 0xBB, 0xBF];
        raw.extend_from_slice("merah\r\nbiru-çø\r\nmerah\r\n".as_bytes());
        std::fs::write(&list_path, raw).unwrap();

        let lines = kibo::intruder::simple_list_generator::read_payload_file(&list_path)
            .expect("read UTF-8 payload file");
        assert_eq!(lines, vec!["merah", "biru-çø", "merah"]);

        let mut tab = AttackTab::new("1");
        let mut ui = PanelUi::default();
        let mut dialogs = PanelDialogs::default();

        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::SimpleLoaded(Ok(lines)),
        );
        assert_eq!(
            tab.payloads.sets[0].simple.items,
            vec!["merah", "biru-çø", "merah"]
        );
        assert_eq!(tab.payloads.sets[0].count(), Some(3));

        // Select row 2, then deduplicate: duplicate removed and out-of-bounds selection cleared.
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::SelectItem(Some(2)),
        );
        apply_pay("", &mut tab, &mut ui, &mut dialogs, PayEdit::SimpleDedupe);
        assert_eq!(tab.payloads.sets[0].simple.items, vec!["merah", "biru-çø"]);
        assert_eq!(ui.list_selected, None);

        // Empty file and read error surface explicit notes without discarding loaded items.
        let empty_path = dir.join("empty.txt");
        std::fs::write(&empty_path, b"").unwrap();
        let empty_lines =
            kibo::intruder::simple_list_generator::read_payload_file(&empty_path).unwrap();
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::SimpleLoaded(Ok(empty_lines)),
        );
        assert_eq!(tab.payloads.sets[0].simple.items, vec!["merah", "biru-çø"]);
        assert_eq!(
            tab.payloads.sets[0].simple.note,
            "Loaded 0 payloads (empty file)."
        );

        let err =
            kibo::intruder::simple_list_generator::read_payload_file(&dir.join("missing.txt"))
                .unwrap_err();
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::SimpleLoaded(Err(err)),
        );
        assert!(
            tab.payloads.sets[0]
                .simple
                .note
                .starts_with("Could not load")
                || tab.payloads.sets[0]
                    .simple
                    .note
                    .starts_with("Could not read")
        );
        assert_eq!(tab.payloads.sets[0].simple.items, vec!["merah", "biru-çø"]);

        // Runtime file inspected off-thread preserves count & error feedback.
        let inspected = kibo::intruder::runtime_file_generator::RuntimeFileGenerator::inspect_file(
            list_path.clone(),
        );
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::RuntimeLoaded(inspected),
        );
        assert_eq!(tab.payloads.sets[0].runtime_file.count(), Some(3));
        assert_eq!(tab.payloads.sets[0].runtime_file.status, "3 lines");

        // Switch active payload set to set 1 (Cluster bomb) without touching set 0.
        tab.positions.attack_type = kibo::intruder::AttackType::ClusterBomb;
        tab.payloads
            .set_attack(kibo::intruder::AttackType::ClusterBomb, 2);
        apply_pay("", &mut tab, &mut ui, &mut dialogs, PayEdit::ChooseSet(1));
        apply_pay("", &mut tab, &mut ui, &mut dialogs, PayEdit::Type(5)); // Null payloads
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::NullIndefinite(true),
        );
        assert_eq!(request_count(&tab.payloads, 2), "unknown");
        apply_pay("", &mut tab, &mut ui, &mut dialogs, PayEdit::ChooseSet(0));
        assert_eq!(tab.payloads.sets[0].selected, 0);
        assert_eq!(tab.payloads.sets[0].simple.items, vec!["merah", "biru-çø"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transformasi_ui_move_edit_and_cancel() {
        use kibo::intruder::payload_processor::{ProcessingRule, RuleKind};
        let mut tab = AttackTab::new("1");
        let mut ui = PanelUi::default();
        let mut dialogs = PanelDialogs::default();

        // Seed two rules: A (disabled prefix "old_") and B (active prefix "b_").
        tab.payloads.sets[0].processor.rules = vec![
            ProcessingRule {
                enabled: false,
                kind: RuleKind::Prefix,
                a: "old_".into(),
                b: String::new(),
                from: 0,
                length: 0,
                location: false,
            },
            ProcessingRule {
                enabled: true,
                kind: RuleKind::Prefix,
                a: "b_".into(),
                b: String::new(),
                from: 0,
                length: 0,
                location: false,
            },
        ];

        // Select B (index 1) and move it Up -> now at index 0, selection follows it.
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::RuleSelect(Some(1)),
        );
        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::Up);
        assert_eq!(ui.rule_selected, Some(0));
        assert_eq!(tab.payloads.sets[0].processor.rules[0].a, "b_");
        assert_eq!(tab.payloads.sets[0].processor.rules[1].a, "old_");
        assert!(tab.payloads.sets[0].processor.rules[0].enabled);
        assert!(!tab.payloads.sets[0].processor.rules[1].enabled);

        // Select A (index 1), start Edit, type a new prefix, then Cancel -> A stays "old_" & disabled.
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::RuleSelect(Some(1)),
        );
        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::Edit);
        assert!(dialogs.rule.is_some());
        apply_rules(
            &mut tab,
            &mut ui,
            &mut dialogs,
            RuleEvent::DialogField(RuleField::Prefix("mutated_".into())),
        );
        apply_rules(&mut tab, &mut ui, &mut dialogs, RuleEvent::DialogCancel);
        assert!(dialogs.rule.is_none());
        assert_eq!(tab.payloads.sets[0].processor.rules[1].a, "old_");
        assert!(!tab.payloads.sets[0].processor.rules[1].enabled);

        // ExpressionList Loaded event appends UTF-8 Unicode lines without clobbering existing entries.
        apply_list(
            &mut tab,
            &mut ui,
            ListTarget::Match,
            ListEvent::Loaded(Ok(vec!["token-çø".into(), String::new(), "err_42".into()])),
        );
        assert!(
            tab.options
                .grep_expressions
                .contains(&"token-çø".to_string())
        );
        assert!(tab.options.grep_expressions.contains(&"err_42".to_string()));
        assert!(!tab.options.grep_expressions.iter().any(|s| s.is_empty()));
    }

    #[test]
    fn sql_chooser_loads_bundled_probes_and_cancel_leaves_payloads_untouched() {
        let offered = list_choices::offered(None, SqlCatalogue::standard());
        let sql_idx = offered
            .iter()
            .position(|c| c.adds() && c.name.contains("SQL injection for SQLite"))
            .expect("SQLite list index");
        let header_idx = offered
            .iter()
            .position(|c| !c.adds() && c.name == list_choices::SQL_HEADER)
            .expect("SQL header index");

        let mut tab = AttackTab::new("1");
        let mut ui = PanelUi::default();
        let mut dialogs = PanelDialogs::default();

        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::FromListMenu(true),
        );
        assert!(ui.from_list_open);
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::SimpleFromList(sql_idx),
        );
        assert!(!ui.from_list_open);
        let loaded_items = tab.payloads.sets[0].simple.items.clone();
        assert!(!loaded_items.is_empty());
        assert!(tab.payloads.sets[0].simple.note.contains("SQL injection"));

        // Re-opening chooser and cancelling / picking non-adding header keeps loaded items intact.
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::FromListMenu(true),
        );
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::FromListMenu(false),
        );
        apply_pay(
            "",
            &mut tab,
            &mut ui,
            &mut dialogs,
            PayEdit::SimpleFromList(header_idx),
        );
        assert_eq!(tab.payloads.sets[0].simple.items, loaded_items);
    }
}
