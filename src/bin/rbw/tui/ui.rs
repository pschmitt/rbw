// Rendering for the vault browser. Pure view code: it reads `App` state and
// draws, never mutating. Layout math needs a few numeric casts that the crate's
// strict lints would otherwise flag; they're bounded by terminal dimensions.
#![allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::tuple_array_conversions
)]

use ratatui::{
    layout::{Alignment, Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{
        Block, BorderType, Borders, Clear, List, ListItem, ListState,
        Paragraph, Wrap,
    },
    Frame,
};
use unicode_width::UnicodeWidthStr as _;

use crate::commands::{
    self, DecryptedCipher, DecryptedData, DecryptedSearchCipher,
};

use super::app::send_row;
use super::app::{
    AccountsView, App, AttachmentView, EditForm, ItemSettingRow,
    ItemSettingsView, Level, Mode, PasskeyView, PickerView, Prompt,
    ReferenceRow, SendsView, SettingValue, SettingsView,
};
use super::keymap::TuiAction;

const ACCENT: Color = Color::Cyan;
const SELECT_BG: Color = Color::Rgb(38, 44, 66);
const DIM: Color = Color::Rgb(128, 132, 148);
// Foreground (not background) so it stays legible layered under the list's
// own row-selection highlight. Same red the CLI's `list`/`search` use for
// grep-style match highlighting (ANSI "1;31").
const MATCH: Color = Color::Red;
const MASK: &str = "••••••••";
const SEARCH_PROMPT: &str = "❯ ";
const LABEL_W: usize = 12;
// Below this many columns the side-by-side list/details split gets too cramped,
// so we stack them vertically instead.
const NARROW_WIDTH: u16 = 80;

// The list/detail split for the main area, shared by `render` and mouse
// hit-testing (`pane_at`) so a click is judged against exactly the geometry
// that was last drawn.
pub fn pane_layout(main: Rect) -> (Rect, Rect) {
    // On a wide terminal, put the list and details side by side. When there
    // isn't room for a readable details column, stack them instead — details
    // on top, list below (so the selection and its details stay together).
    if main.width >= NARROW_WIDTH {
        let [list_area, detail_area] = Layout::horizontal([
            Constraint::Percentage(40),
            Constraint::Min(0),
        ])
        .areas(main);
        (list_area, detail_area)
    } else {
        let [detail_area, list_area] = Layout::vertical([
            Constraint::Percentage(50),
            Constraint::Min(0),
        ])
        .areas(main);
        (list_area, detail_area)
    }
}

// Splits the full terminal area the same way `render` does, returning the
// main (list+detail) area used for hit-testing mouse clicks.
pub fn main_area(full: Rect) -> Rect {
    let [main, _search, _status] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(full);
    main
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    List,
    Detail,
}

// Which pane (if either) a mouse event at `(x, y)` in the full terminal area
// landed in.
pub fn pane_at(full: Rect, x: u16, y: u16) -> Option<Pane> {
    let (list_area, detail_area) = pane_layout(main_area(full));
    let hit =
        |r: Rect| x >= r.x && x < r.right() && y >= r.y && y < r.bottom();
    if hit(detail_area) {
        Some(Pane::Detail)
    } else if hit(list_area) {
        Some(Pane::List)
    } else {
        None
    }
}

// Which filtered-list index (if any) a click at `(x, y)` in the full
// terminal area lands on. Items are always exactly one row tall and,
// because `render_list` hands the widget a freshly-offset-0 `ListState`
// every frame, ratatui's own scroll math collapses to: show item 0 unless
// the selection doesn't fit, in which case scroll just far enough to keep
// it as the last visible row. Mirrored here so a click resolves against the
// same row the last frame actually drew.
pub fn list_index_at(full: Rect, app: &App, x: u16, y: u16) -> Option<usize> {
    let (list_area, _) = pane_layout(main_area(full));
    let inner = block("", false).inner(list_area);
    if x < inner.x || x >= inner.right() || y < inner.y || y >= inner.bottom()
    {
        return None;
    }
    let total = app.filtered.len();
    if total == 0 {
        return None;
    }
    let height = usize::from(inner.height);
    let offset = app.selected.saturating_sub(height.saturating_sub(1));
    let row = usize::from(y - inner.y);
    let index = offset + row;
    (index < total).then_some(index)
}

pub fn render(f: &mut Frame, app: &App) {
    if let Mode::LockedPrompt(name) = &app.mode {
        f.render_widget(Clear, f.area());
        render_locked_prompt(f, name, f.area());
        return;
    }
    if let Mode::ScreenLocked(name) = &app.mode {
        f.render_widget(Clear, f.area());
        render_screen_locked(f, name, f.area());
        return;
    }
    if let Mode::SessionExpiredPrompt(name) = &app.mode {
        f.render_widget(Clear, f.area());
        render_session_expired_prompt(f, name, f.area());
        return;
    }

    // Search bar sits at the bottom (fzf-style), just above the status line.
    let [main, search, status] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(f.area());

    let (list_area, detail_area) = pane_layout(main);
    render_list(f, app, list_area);
    render_detail(f, app, detail_area);
    render_search(f, app, search);
    render_status(f, app, status);

    match &app.mode {
        Mode::Edit(form) => render_form(f, form, main),
        Mode::ConfirmDiscard(form) => {
            render_form(f, form, main);
            render_confirm_discard(f, main);
        }
        Mode::ConfirmDelete => render_confirm(f, app, main),
        Mode::Attachments(view) => render_attachments(f, view, main),
        Mode::Passkeys(view) => render_passkeys(f, view, main),
        Mode::ItemSettings(view) => render_item_settings(f, view, main),
        Mode::Sends(view) => render_sends(f, view, main),
        Mode::Accounts(view) => render_accounts(f, view, main),
        Mode::ConfirmClearCredentialSource(name) => {
            render_confirm_clear_credential_source(f, name, main);
        }
        Mode::Prompt(prompt) => render_prompt(f, prompt, main),
        Mode::Picker(picker) => render_picker(f, picker, main),
        Mode::Settings(view) => render_settings(f, view, main),
        Mode::Help => render_help(f, app, main),
        Mode::Normal | Mode::Search => {}
        Mode::LockedPrompt(_)
        | Mode::ScreenLocked(_)
        | Mode::SessionExpiredPrompt(_) => {
            unreachable!()
        }
    }
}

fn block(title: &str, focused: bool) -> Block<'_> {
    let border = if focused { ACCENT } else { DIM };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border))
        .title(Span::styled(
            format!(" {title} "),
            Style::default()
                .fg(if focused { ACCENT } else { DIM })
                .bold(),
        ))
}

fn render_search(f: &mut Frame, app: &App, area: Rect) {
    let searching = matches!(app.mode, Mode::Search);
    let prompt_color = if searching { ACCENT } else { DIM };
    let value = app.filter.value();
    let avail = usize::from(area.width).saturating_sub(SEARCH_PROMPT.width());
    // Text that fits shows whole, with its scope prefixes (`u:`, ...)
    // coloured; longer text scrolls to keep the cursor in view.
    let fits = value.width() < avail;
    let (scrolled, cursor_col) = if fits {
        (String::new(), app.filter.cursor_display_col())
    } else {
        app.filter.view(avail)
    };
    let text = if value.is_empty() && !searching {
        Line::from(vec![
            Span::styled(SEARCH_PROMPT, Style::default().fg(prompt_color)),
            Span::styled(
                "type to search · tab for actions",
                Style::default().fg(DIM).italic(),
            ),
        ])
    } else {
        let mut spans = vec![Span::styled(
            SEARCH_PROMPT,
            Style::default().fg(prompt_color),
        )];
        if fits {
            spans.extend(styled_ranges(
                value,
                &commands::scope_prefix_ranges(value),
                Style::default(),
                Style::default().fg(ACCENT).bold(),
            ));
        } else {
            spans.push(Span::raw(scrolled));
        }
        Line::from(spans)
    };
    f.render_widget(Paragraph::new(text), area);

    if searching {
        let x = area.x + SEARCH_PROMPT.width() as u16 + cursor_col as u16;
        f.set_cursor_position((
            x.min(area.right().saturating_sub(1)),
            area.y,
        ));
    }
}

fn type_marker(kind: &str) -> Span<'static> {
    let color = match kind {
        "Login" => Color::Green,
        "Card" => Color::Yellow,
        "Identity" => Color::Magenta,
        "SecureNote" => Color::Blue,
        "SshKey" => ACCENT,
        _ => DIM,
    };
    Span::styled("● ", Style::default().fg(color))
}

fn render_list(f: &mut Frame, app: &App, area: Rect) {
    let focused = matches!(app.mode, Mode::Normal | Mode::Search)
        && !app.detail_focused;
    let total = app.search.len();
    let count = app.filtered.len();
    let title = if count == total {
        format!("rbw · {total} items")
    } else {
        format!("rbw · {count}/{total}")
    };
    let b = block(&title, focused);
    let inner = b.inner(area);
    f.render_widget(b, area);

    if app.filtered.is_empty() {
        let msg = Paragraph::new(Text::styled(
            "\n  no matching items",
            Style::default().fg(DIM).italic(),
        ));
        f.render_widget(msg, inner);
        return;
    }

    let width = inner.width as usize;
    let query = app.filter.value();
    let items: Vec<ListItem> = app
        .filtered
        .iter()
        .map(|&i| list_item(&app.search[i], app.badge(i), width, query))
        .collect();

    let list = List::new(items)
        .highlight_style(
            Style::default().bg(SELECT_BG).fg(Color::White).bold(),
        )
        .highlight_symbol("▌");

    let mut state = ListState::default();
    state.select(Some(app.selected));
    f.render_stateful_widget(list, inner, &mut state);
}

// Splits `text` into styled spans, painting the byte ranges in `ranges`
// (already merged/sorted, from `commands::highlight_ranges`) with
// `base_style` patched to `MATCH` foreground + bold, and everything else
// with `base_style` plain. Known limitation: on the currently-selected row,
// `List`'s own highlight style wins outright and this doesn't show through —
// acceptable since that row is already visually distinct (background +
// marker) and its full detail is in the side pane.
fn highlighted_spans(
    text: &str,
    ranges: &[(usize, usize)],
    base_style: Style,
) -> Vec<Span<'static>> {
    styled_ranges(text, ranges, base_style, base_style.fg(MATCH).bold())
}

// Splits `text` into styled spans: the byte ranges in `ranges` (sorted,
// non-overlapping) get `range_style`, everything else gets `base_style`.
fn styled_ranges(
    text: &str,
    ranges: &[(usize, usize)],
    base_style: Style,
    range_style: Style,
) -> Vec<Span<'static>> {
    if ranges.is_empty() {
        return vec![Span::styled(text.to_string(), base_style)];
    }
    let mut spans = Vec::new();
    let mut pos = 0;
    for &(s, e) in ranges {
        // Defensive: overlapping, out-of-order or out-of-range input (or an
        // offset that is not a char boundary) never panics or repeats text.
        let e = e.min(text.len());
        let s = s.max(pos);
        if s >= e || !text.is_char_boundary(s) || !text.is_char_boundary(e) {
            continue;
        }
        if s > pos {
            spans.push(Span::styled(text[pos..s].to_string(), base_style));
        }
        spans.push(Span::styled(text[s..e].to_string(), range_style));
        pos = e;
    }
    if pos < text.len() {
        spans.push(Span::styled(text[pos..].to_string(), base_style));
    }
    spans
}

fn list_item(
    entry: &DecryptedSearchCipher,
    badge: Option<&str>,
    width: usize,
    query: &str,
) -> ListItem<'static> {
    let marker = type_marker(&entry.entry_type);
    let name = entry.name.clone();
    let user = entry.user.clone();

    // Account badge (only present when more than one account is configured).
    let badge_text = badge.map(|b| format!("{b} "));
    let badge_w = badge_text
        .as_deref()
        .map_or(0, unicode_width::UnicodeWidthStr::width);

    // Only reachable when the archived-filter mode isn't `Hide` (otherwise
    // archived rows are excluded from `app.filtered` entirely), so this
    // only shows up when it's actually useful to distinguish rows.
    let archived_text = entry.archived.then_some("archived ");
    let archived_w = archived_text.map_or(0, str::len);

    let mut left = vec![marker];
    if let Some(archived_text) = archived_text {
        left.push(Span::styled(archived_text, Style::default().fg(DIM)));
    }
    if let Some(badge_text) = &badge_text {
        left.push(Span::styled(
            badge_text.clone(),
            Style::default().fg(Color::Magenta),
        ));
    }
    left.extend(highlighted_spans(
        &name,
        &commands::highlight_ranges(
            query,
            commands::SearchField::Name,
            &name,
        ),
        Style::default(),
    ));
    if let Some(user) = &user {
        left.push(Span::raw("  "));
        left.extend(highlighted_spans(
            user,
            &commands::highlight_ranges(
                query,
                commands::SearchField::User,
                user,
            ),
            Style::default().fg(DIM),
        ));
    }
    let folder = entry.folder.clone();

    // Right-align the folder tag within the row when there's room.
    let left_w: usize = 2 // marker
        + archived_w
        + badge_w
        + name.width()
        + user.as_deref().map_or(0, |u| u.width() + 2);
    if let Some(folder) = folder {
        let tag = format!("{folder} ");
        let tag_w = tag.width() + 1;
        // 2 accounts for the highlight symbol / left padding.
        if left_w + tag_w + 2 < width {
            let pad = width - left_w - tag_w - 1;
            left.push(Span::raw(" ".repeat(pad)));
            left.extend(highlighted_spans(
                &tag,
                &commands::highlight_ranges(
                    query,
                    commands::SearchField::Folder,
                    &tag,
                ),
                Style::default().fg(Color::Blue),
            ));
        }
    }

    ListItem::new(Line::from(left))
}

fn render_detail(f: &mut Frame, app: &App, area: Rect) {
    let focused =
        matches!(app.mode, Mode::Normal | Mode::Search) && app.detail_focused;
    let b = block("details", focused);
    let inner = b.inner(area);
    f.render_widget(b, area);

    let Some(detail) = app.current_detail() else {
        app.detail_max_scroll.set(0);
        let msg = if app.current_search().is_some() {
            "  decrypting…"
        } else {
            "  select an item"
        };
        f.render_widget(
            Paragraph::new(Text::styled(
                format!("\n{msg}"),
                Style::default().fg(DIM).italic(),
            )),
            inner,
        );
        return;
    };

    let scope = app.current_scope();
    let lines = detail_lines_with_scope(
        detail,
        app.reveal,
        app.filter.value(),
        scope.as_ref(),
    );
    // Clamp to content that actually overflows the pane, so scrolling a
    // preview that already fits is a visible no-op instead of pushing
    // content off the top. Cached back onto `app` so the next keypress
    // (handled before the next render) can clamp itself the same way.
    // `Paragraph::line_count` would give this exactly, but it's behind an
    // unstable ratatui feature; word-wrapped row estimate is close enough
    // for a soft scroll clamp.
    let max_scroll = wrapped_row_count(&lines, inner.width)
        .saturating_sub(inner.height as usize);
    app.detail_max_scroll
        .set(u16::try_from(max_scroll).unwrap_or(u16::MAX));
    let scroll = (app.detail_scroll as usize).min(max_scroll) as u16;
    let para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    f.render_widget(para, inner);
}

// Greedy word-wrap row estimate for a block of lines at `width` columns,
// mirroring `Wrap { trim: false }` closely enough to size a scroll clamp.
fn wrapped_row_count(lines: &[Line<'_>], width: u16) -> usize {
    if width == 0 {
        return lines.len();
    }
    let width = width as usize;
    lines
        .iter()
        .map(|line| {
            let text: String =
                line.spans.iter().map(|s| s.content.as_ref()).collect();
            if text.is_empty() {
                return 1;
            }
            let mut rows = 1usize;
            let mut col = 0usize;
            for word in text.split_inclusive(' ') {
                let w = word.width();
                if col > 0 && col + w > width {
                    rows += 1;
                    col = 0;
                }
                col += w;
            }
            rows
        })
        .sum()
}

fn row(label: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{label:>LABEL_W$}  "),
            Style::default().fg(DIM),
        ),
        Span::raw(value.into()),
    ])
}

// Appended after a row's value to remind you it's one keypress away from the
// clipboard — ⌥ (Alt) because that's the chord that works no matter whether
// the search bar or the list has focus; the plain letter (e.g. 'u') only
// works from the list. Doesn't reflect a rebound `copyUsername`/
// `copyPassword`/`copyTotp` — see the `tui.keys` known gap.
fn copy_hint(chord: &str) -> Span<'static> {
    Span::styled(
        format!("  (⌥{chord} copy)"),
        Style::default().fg(DIM).italic(),
    )
}

// Like `row`, but highlights the parts of `value` that matched `query` (see
// `commands::highlight_ranges`) instead of rendering it plain. `hint`, if
// non-empty, is passed to `copy_hint` and appended after the value.
fn highlighted_row(
    label: &str,
    value: &str,
    query: &str,
    field: commands::SearchField,
    hint: &str,
) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{label:>LABEL_W$}  "),
        Style::default().fg(DIM),
    )];
    spans.extend(highlighted_spans(
        value,
        &commands::highlight_ranges(query, field, value),
        Style::default(),
    ));
    if !hint.is_empty() {
        spans.push(copy_hint(hint));
    }
    Line::from(spans)
}

// Like `highlighted_row`, but for a value that's masked until `reveal`:
// revealed, it highlights matches the same as any other field; masked, the
// value itself stays hidden but a red " *" after the mask still tells you
// it's *why* this entry matched (mirrors `search_match`'s own scan of
// hidden/sensitive fields, which already counts them — this just makes that
// visible). `hint`, if non-empty, is passed to `copy_hint` and appended
// after the value (either mask or, revealed, the real thing).
fn secret_row(
    label: &str,
    value: &str,
    reveal: bool,
    query: &str,
    field: commands::SearchField,
    hint: &str,
) -> Line<'static> {
    let ranges = commands::highlight_ranges(query, field, value);
    let mut spans = vec![Span::styled(
        format!("{label:>LABEL_W$}  "),
        Style::default().fg(DIM),
    )];
    if reveal {
        spans.extend(highlighted_spans(
            value,
            &ranges,
            Style::default().fg(Color::Yellow),
        ));
    } else {
        spans.push(Span::styled(
            MASK.to_string(),
            Style::default().fg(Color::Yellow),
        ));
        if !ranges.is_empty() {
            spans.push(Span::styled(" *", Style::default().fg(MATCH).bold()));
        }
    }
    if !hint.is_empty() {
        spans.push(copy_hint(hint));
    }
    Line::from(spans)
}

// The detail lines of what custom fields carry for rbw or Keyguard.
fn item_data_lines(
    lines: &mut Vec<Line<'static>>,
    data: &rbw::item_fields::ItemData,
    reveal: bool,
    query: &str,
) {
    use rbw::item_fields::VariableSource;
    if !data.tags.is_empty() {
        lines.push(row("tags", data.tags.join(", ")));
    }
    if let Some(icon) = &data.icon {
        lines.push(row("icon", icon.clone()));
    }
    if !data.passkey_prf.is_empty() {
        lines.push(row(
            "passkey PRF",
            format!("secrets for {} passkey(s)", data.passkey_prf.len()),
        ));
    }
    if data.ssh_certificate.is_some() || !data.ssh_bookmarks.is_empty() {
        lines.push(Line::raw(""));
        lines.push(section("ssh"));
        if let Some(certificate) = &data.ssh_certificate {
            lines.push(row("certificate", certificate.trim().to_string()));
        }
        for bookmark in &data.ssh_bookmarks {
            lines.push(row(&bookmark.name, bookmark.url.clone()));
        }
    }
    if let Some(key) = &data.gpg_key {
        lines.push(Line::raw(""));
        lines.push(section("gpg key"));
        if let Some(fingerprint) = &key.fingerprint {
            lines.push(row("fingerprint", fingerprint.clone()));
        }
        if let Some(public_key) = &key.public_key {
            for (i, line) in public_key.trim().lines().enumerate() {
                lines.push(row(
                    if i == 0 { "public key" } else { "" },
                    line.to_string(),
                ));
            }
        }
        if let Some(private_key) = &key.private_key {
            lines.push(secret_row(
                "private key",
                private_key.trim(),
                reveal,
                query,
                commands::SearchField::Secret,
                "",
            ));
        }
        if let Some(passphrase) = &key.passphrase {
            lines.push(secret_row(
                "passphrase",
                passphrase,
                reveal,
                query,
                commands::SearchField::Secret,
                "",
            ));
        }
    }
    if let Some(environment) = &data.environment {
        lines.push(Line::raw(""));
        lines.push(section("environment"));
        for variable in &environment.variables {
            match &variable.source {
                VariableSource::Literal { value } => {
                    lines.push(secret_row(
                        &variable.name,
                        value,
                        reveal,
                        query,
                        commands::SearchField::Field,
                        "",
                    ));
                }
                VariableSource::Reference { item, field } => lines.push(row(
                    &variable.name,
                    format!(
                        "→ {item} {}",
                        field.as_deref().unwrap_or("password")
                    ),
                )),
                VariableSource::Unset => {
                    lines.push(row(&variable.name, "(unset)"));
                }
                VariableSource::Unsupported => {
                    lines.push(row(&variable.name, "(not supported by rbw)"));
                }
            }
        }
    }
    if !data.references.is_empty() {
        lines.push(Line::raw(""));
        lines.push(section("references"));
        for (name, reference) in &data.references {
            lines.push(row(
                &rbw::item_fields::reference_label(name).to_lowercase(),
                reference.describe(),
            ));
        }
    }
}

#[allow(clippy::ref_option)]
fn opt_row(
    lines: &mut Vec<Line<'static>>,
    label: &str,
    value: &Option<String>,
) {
    if let Some(v) = value {
        if !v.is_empty() {
            lines.push(row(label, v.clone()));
        }
    }
}

// A relation row, its value in yellow when out of sync.
fn status_row(
    label: &str,
    value: String,
    status: commands::FollowStatus,
) -> Line<'static> {
    let mut line = row(label, value);
    if status != commands::FollowStatus::InSync {
        if let Some(span) = line.spans.last_mut() {
            span.style = span.style.fg(Color::Yellow);
        }
    }
    line
}

#[cfg(test)]
fn detail_lines(
    detail: &DecryptedCipher,
    reveal: bool,
    query: &str,
) -> Vec<Line<'static>> {
    detail_lines_with_scope(detail, reveal, query, None)
}

fn detail_lines_with_scope(
    detail: &DecryptedCipher,
    reveal: bool,
    query: &str,
    scope: Option<&commands::TuiEntryScope>,
) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();

    lines.push(Line::from(highlighted_spans(
        &detail.name,
        &commands::highlight_ranges(
            query,
            commands::SearchField::Name,
            &detail.name,
        ),
        Style::default().fg(ACCENT).bold(),
    )));
    lines.push(Line::from(Span::styled(
        type_name(&detail.data).to_string(),
        Style::default().fg(DIM).italic(),
    )));
    if let Some(folder) = &detail.folder {
        lines.push(highlighted_row(
            "folder",
            folder,
            query,
            commands::SearchField::Folder,
            "",
        ));
    }
    if detail.reprompt {
        lines.push(row("reprompt", "asks for the master password"));
    }
    if let Some(scope) = scope {
        if let Some(organization) = &scope.organization {
            lines.push(highlighted_row(
                "org",
                organization,
                query,
                commands::SearchField::Organization,
                "",
            ));
        }
        for collection in &scope.collections {
            lines.push(highlighted_row(
                "collection",
                collection,
                query,
                commands::SearchField::Collection,
                "",
            ));
        }
    }
    lines.push(Line::raw(""));

    match &detail.data {
        DecryptedData::Login {
            username,
            password,
            totp,
            uris,
            fido2_credentials,
        } => {
            if let Some(username) = username {
                lines.push(highlighted_row(
                    "username",
                    username,
                    query,
                    commands::SearchField::User,
                    "u",
                ));
            }
            if let Some(pw) = password {
                lines.push(secret_row(
                    "password",
                    pw,
                    reveal,
                    query,
                    commands::SearchField::Secret,
                    "p",
                ));
            }
            if let Some(totp) = totp {
                lines.push(totp_line(totp, reveal));
            }
            if let Some(uris) = uris {
                for (i, uri) in uris.iter().enumerate() {
                    let label = if i == 0 { "url" } else { "" };
                    lines.push(highlighted_row(
                        label,
                        &uri.uri,
                        query,
                        commands::SearchField::Uri,
                        "",
                    ));
                }
            }
            // Never renders the raw key material -- just enough to confirm
            // a passkey is present and which relying party/account it's
            // for.
            for (i, cred) in fido2_credentials.iter().enumerate() {
                let label = if i == 0 { "passkey" } else { "" };
                let rp = cred.rp_name.as_deref().unwrap_or("(unknown rp)");
                let user = cred
                    .user_display_name
                    .as_deref()
                    .or(cred.user_name.as_deref());
                let value = user.map_or_else(
                    || rp.to_string(),
                    |user| format!("{rp} ({user})"),
                );
                lines.push(row(label, value));
            }
        }
        DecryptedData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            opt_row(&mut lines, "cardholder", cardholder_name);
            if let Some(number) = number {
                lines.push(secret_row(
                    "number",
                    number,
                    reveal,
                    query,
                    commands::SearchField::Secret,
                    "",
                ));
            }
            opt_row(&mut lines, "brand", brand);
            if exp_month.is_some() || exp_year.is_some() {
                let m = exp_month.as_deref().unwrap_or("--");
                let y = exp_year.as_deref().unwrap_or("----");
                lines.push(row("expires", format!("{m}/{y}")));
            }
            if let Some(code) = code {
                lines.push(secret_row(
                    "cvv",
                    code,
                    reveal,
                    query,
                    commands::SearchField::Secret,
                    "",
                ));
            }
        }
        DecryptedData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
            company,
            ..
        } => {
            let name: Vec<&str> = [title, first_name, middle_name, last_name]
                .into_iter()
                .filter_map(|v| v.as_deref())
                .collect();
            if !name.is_empty() {
                lines.push(row("name", name.join(" ")));
            }
            if let Some(username) = username {
                lines.push(highlighted_row(
                    "username",
                    username,
                    query,
                    commands::SearchField::User,
                    "u",
                ));
            }
            opt_row(&mut lines, "company", company);
            opt_row(&mut lines, "email", email);
            opt_row(&mut lines, "phone", phone);
            opt_row(&mut lines, "address", address1);
            opt_row(&mut lines, "", address2);
            opt_row(&mut lines, "", address3);
            opt_row(&mut lines, "city", city);
            opt_row(&mut lines, "state", state);
            opt_row(&mut lines, "zip", postal_code);
            opt_row(&mut lines, "country", country);
            for (label, value) in [
                ("ssn", ssn),
                ("license", license_number),
                ("passport", passport_number),
            ] {
                if let Some(value) =
                    value.as_deref().filter(|v| !v.is_empty())
                {
                    lines.push(secret_row(
                        label,
                        value,
                        reveal,
                        query,
                        commands::SearchField::Secret,
                        "",
                    ));
                }
            }
        }
        DecryptedData::BankAccount(_)
        | DecryptedData::DriversLicense(_)
        | DecryptedData::Passport(_) => {
            if let Some((kind, values)) = detail.data.document() {
                for (field, value) in values.fields(kind) {
                    let label = field.label.to_lowercase();
                    if field.secret {
                        lines.push(secret_row(
                            &label,
                            value,
                            reveal,
                            query,
                            commands::SearchField::Secret,
                            "",
                        ));
                    } else {
                        lines.push(row(&label, value.to_string()));
                    }
                }
            }
        }
        DecryptedData::SecureNote => {}
        DecryptedData::Unknown { cipher_type } => {
            lines.push(row(
                "unsupported",
                format!("item type {cipher_type} (read-only in rbw)"),
            ));
        }
        DecryptedData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => {
            opt_row(&mut lines, "fingerprint", fingerprint);
            opt_row(&mut lines, "public key", public_key);
            if let Some(pk) = private_key {
                lines.push(secret_row(
                    "private key",
                    pk,
                    reveal,
                    query,
                    commands::SearchField::Secret,
                    "",
                ));
            }
        }
    }

    // With the relations known, their raw fields (`dev.pschmitt.rbw.follows`, `.link.N`,
    // `keyguard.link.N`) are shown as the entries they point at instead.
    let relations = scope.map(|scope| &scope.relations);
    // What the custom fields carry (tags, a certificate, a GPG key, ...) is
    // shown as such, and those fields are left out of "custom fields".
    let item_data = crate::item_settings::item_data(
        &detail.fields,
        &detail.data,
        &crate::item_settings::features(),
    );
    item_data_lines(&mut lines, &item_data, reveal, query);
    let fields: Vec<&commands::DecryptedField> = detail
        .fields
        .iter()
        .enumerate()
        .filter(|(index, _)| !item_data.fields.contains(index))
        .map(|(_, field)| field)
        .filter(|field| {
            relations.is_none_or(commands::EntryRelations::is_empty)
                || !commands::is_relation_field(field)
        })
        .collect();
    if !fields.is_empty() {
        lines.push(Line::raw(""));
        lines.push(section("custom fields"));
        for field in fields {
            let label = field.name.clone().unwrap_or_default();
            let value = field.value.clone().unwrap_or_default();
            let hidden =
                matches!(field.ty, Some(rbw::api::FieldType::Hidden));
            if hidden {
                lines.push(secret_row(
                    &label,
                    &value,
                    reveal,
                    query,
                    commands::SearchField::Field,
                    "",
                ));
            } else {
                lines.push(highlighted_row(
                    &label,
                    &value,
                    query,
                    commands::SearchField::Field,
                    "",
                ));
            }
        }
    }

    if let Some(relations) = relations.filter(|r| !r.is_empty()) {
        lines.push(Line::raw(""));
        lines.push(section("relations"));
        let names = |refs: &[commands::EntryRef]| {
            refs.iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        if let Some(follows) = &relations.follows {
            let leader = follows
                .leader
                .as_ref()
                .map_or(follows.leader_id.as_str(), |l| l.name.as_str());
            lines.push(status_row(
                "follows",
                format!("{leader} ({})", follows.status),
                follows.status,
            ));
        }
        for follower in &relations.followers {
            lines.push(status_row(
                "followed by",
                format!("{} ({})", follower.follower.name, follower.status),
                follower.status,
            ));
        }
        if !relations.links.is_empty() {
            lines.push(row("linked", names(&relations.links)));
        }
        if !relations.linked_from.is_empty() {
            lines.push(row("linked from", names(&relations.linked_from)));
        }
    }

    if let Some(notes) = &detail.notes {
        if !notes.is_empty() {
            lines.push(Line::raw(""));
            lines.push(section("notes"));
            for line in notes.lines() {
                lines.push(Line::from(highlighted_spans(
                    line,
                    &commands::highlight_ranges(
                        query,
                        commands::SearchField::Notes,
                        line,
                    ),
                    Style::default(),
                )));
            }
        }
    }

    let att = detail.attachment_metadata.attachment_count;
    if att > 0 || !detail.history.is_empty() {
        lines.push(Line::raw(""));
        let mut meta = Vec::new();
        if att > 0 {
            meta.push(format!("{att} attachment(s)"));
        }
        if !detail.history.is_empty() {
            meta.push(format!("{} past password(s)", detail.history.len()));
        }
        lines.push(Line::from(Span::styled(
            format!("  {}", meta.join(" · ")),
            Style::default().fg(DIM).italic(),
        )));
    }

    lines
}

fn section(title: &str) -> Line<'static> {
    Line::from(Span::styled(
        title.to_string(),
        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
    ))
}

fn totp_line(secret: &str, reveal: bool) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{:>LABEL_W$}  ", "totp"),
        Style::default().fg(DIM),
    )];
    if reveal {
        let value = crate::commands::generate_totp(secret).map_or_else(
            |_| "invalid TOTP".to_string(),
            |code| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let remaining = 30 - (now % 30);
                format!("{code}   ({remaining}s)")
            },
        );
        spans.push(Span::styled(value, Style::default().fg(Color::Green)));
    } else {
        spans.push(Span::styled(
            MASK.to_string(),
            Style::default().fg(Color::Green),
        ));
        spans.push(copy_hint("t"));
    }
    Line::from(spans)
}

fn type_name(data: &DecryptedData) -> &'static str {
    match data {
        DecryptedData::Login { .. } => "Login",
        DecryptedData::Card { .. } => "Card",
        DecryptedData::Identity { .. } => "Identity",
        DecryptedData::SecureNote => "Secure note",
        DecryptedData::SshKey { .. } => "SSH key",
        DecryptedData::BankAccount(_) => "Bank account",
        DecryptedData::DriversLicense(_) => "Driver's license",
        DecryptedData::Passport(_) => "Passport",
        DecryptedData::Unknown { .. } => "Unsupported",
    }
}

// The status-bar keybinding hint for the current mode, built from the
// actual resolved `Keymap` (post `tui.keys` override) rather than a
// hardcoded default chord — pulled out of `render_status` so it can be unit
// tested without a terminal. `Mode::Edit`/`ConfirmDelete`/`Prompt`/`Help`
// stay literal: their keys are fixed widget semantics (field navigation,
// y/n confirm, "any key closes") that `Keymap` deliberately doesn't cover
// (see the doc comment at the top of `keymap.rs`), and the "esc"/"⇥ actions"
// mentions below are the same — Search's Esc-to-clear and Tab-to-list
// handoff are hardcoded in `App::handle_search`, not resolved through the
// keymap either.
fn status_hint(app: &App) -> String {
    let km = &app.keymap;
    match &app.mode {
        Mode::Search => format!(
            "type to filter · {}/{} select · ⇥ actions · {}/{}/{}/{} copy · {} editor · esc clear",
            km.primary_chord_while_typing(TuiAction::MoveUp),
            km.primary_chord_while_typing(TuiAction::MoveDown),
            km.primary_chord_while_typing(TuiAction::CopyPassword),
            km.primary_chord_while_typing(TuiAction::CopyUsername),
            km.primary_chord_while_typing(TuiAction::CopyTotp),
            km.primary_chord_while_typing(TuiAction::OpenUri),
            km.primary_chord_while_typing(TuiAction::OpenEditor),
        ),
        Mode::Edit(_) => {
            "⏎ save · esc cancel · ⇥ next field · ^R reveal · ^G generate password · ⌥⏎ newline · ^E editor"
                .to_string()
        }
        Mode::ConfirmDiscard(_) => {
            "y discard changes · any other key keeps editing".to_string()
        }
        Mode::ConfirmDelete => {
            "y delete · any other key cancels".to_string()
        }
        Mode::ConfirmClearCredentialSource(_) => {
            "y confirm · n/esc cancel".to_string()
        }
        Mode::Attachments(_) => format!(
            "{} download · {} upload · {} delete · {}/{} select · {} cancel",
            km.primary_chord(TuiAction::AttachmentDownload),
            km.primary_chord(TuiAction::AttachmentUpload),
            km.primary_chord(TuiAction::AttachmentDelete),
            km.primary_chord(TuiAction::AttachmentMoveUp),
            km.primary_chord(TuiAction::AttachmentMoveDown),
            km.primary_chord(TuiAction::AttachmentClose),
        ),
        Mode::Passkeys(view) if view.confirm => {
            "y delete the passkey · any other key cancels".to_string()
        }
        Mode::ItemSettings(_) => format!(
            "{} switch · {}/{} select · {} close",
            km.primary_chord(TuiAction::ItemSettingToggle),
            km.primary_chord(TuiAction::PasskeyMoveUp),
            km.primary_chord(TuiAction::PasskeyMoveDown),
            km.primary_chord(TuiAction::PasskeyClose),
        ),
        Mode::Passkeys(_) => format!(
            "{} delete · {}/{} select · {} close",
            km.primary_chord(TuiAction::PasskeyDelete),
            km.primary_chord(TuiAction::PasskeyMoveUp),
            km.primary_chord(TuiAction::PasskeyMoveDown),
            km.primary_chord(TuiAction::PasskeyClose),
        ),
        Mode::Sends(view) if view.confirm_delete => {
            "y delete the Send · any other key cancels".to_string()
        }
        Mode::Sends(_) => format!(
            "{} new text · {} new file · {} edit · {} copy link · {} delete · {}/{} select · {} close",
            km.primary_chord(TuiAction::SendNew),
            km.primary_chord(TuiAction::SendNewFile),
            km.primary_chord(TuiAction::SendEdit),
            km.primary_chord(TuiAction::SendCopyLink),
            km.primary_chord(TuiAction::SendDelete),
            km.primary_chord(TuiAction::SendMoveUp),
            km.primary_chord(TuiAction::SendMoveDown),
            km.primary_chord(TuiAction::SendClose),
        ),
        Mode::Accounts(_) => format!(
            "{} unlock · {} sync · {} primary · {} add · {} link · {} unlink · {}/{} select · {} close",
            km.display_chords(TuiAction::AccountUnlock).join("/"),
            km.primary_chord(TuiAction::AccountSync),
            km.primary_chord(TuiAction::AccountSetPrimary),
            km.primary_chord(TuiAction::AccountAdd),
            km.primary_chord(TuiAction::AccountSetCredentialSource),
            km.primary_chord(TuiAction::AccountClearCredentialSource),
            km.primary_chord(TuiAction::AccountMoveUp),
            km.primary_chord(TuiAction::AccountMoveDown),
            km.primary_chord(TuiAction::AccountClose),
        ),
        Mode::Prompt(prompt) => prompt.hint.to_string(),
        Mode::Picker(picker) => picker.hint.to_string(),
        Mode::Settings(_) => {
            "⏎ save · esc cancel · ⇥ next field · space toggle".to_string()
        }
        Mode::Help => "↑/↓ scroll · any other key to close".to_string(),
        Mode::LockedPrompt(_) => {
            "⏎/y unlock · q quit · any other key dismiss".to_string()
        }
        Mode::ScreenLocked(_) => "⏎/y unlock · q quit".to_string(),
        Mode::SessionExpiredPrompt(_) => {
            "⏎/y log in · q quit · any other key dismiss".to_string()
        }
        Mode::Normal => format!(
            "{} search · {} edit · {} add · {} delete · {} archive · {}/{}/{} copy · {} field · {} open · {} attach · {} accounts · {} settings · {} sync · {} lock · {} reveal · {} help · {} quit",
            km.primary_chord(TuiAction::ToggleSearch),
            km.primary_chord(TuiAction::StartEdit),
            km.primary_chord(TuiAction::StartAdd),
            km.primary_chord(TuiAction::DeleteEntry),
            km.primary_chord(TuiAction::ToggleArchived),
            km.primary_chord(TuiAction::CopyPassword),
            km.primary_chord(TuiAction::CopyUsername),
            km.primary_chord(TuiAction::CopyTotp),
            km.primary_chord(TuiAction::CopyField),
            km.primary_chord(TuiAction::OpenUri),
            km.primary_chord(TuiAction::OpenAttachments),
            km.primary_chord(TuiAction::OpenAccounts),
            km.primary_chord(TuiAction::OpenSettings),
            km.primary_chord(TuiAction::Sync),
            km.primary_chord(TuiAction::LockScreen),
            km.primary_chord(TuiAction::ToggleReveal),
            km.primary_chord(TuiAction::Help),
            km.primary_chord(TuiAction::Quit),
        ),
    }
}

fn render_status(f: &mut Frame, app: &App, area: Rect) {
    if let Some(status) = &app.status {
        let color = match status.level {
            Level::Info => ACCENT,
            Level::Success => Color::Green,
            Level::Warn => Color::Yellow,
            Level::Error => Color::Red,
        };
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(" {}", status.text),
                Style::default().fg(color).bold(),
            ))),
            area,
        );
        return;
    }

    let hint = status_hint(app);
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {hint}"),
            Style::default().fg(DIM),
        ))),
        area,
    );
}

fn centered(width: u16, height: u16, area: Rect) -> Rect {
    let [row] = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas(area);
    let [col] = Layout::horizontal([Constraint::Length(width)])
        .flex(Flex::Center)
        .areas(row);
    col
}

fn render_form(f: &mut Frame, form: &EditForm, area: Rect) {
    let width = 72u16.min(area.width.saturating_sub(4));
    let height =
        (form.fields.len() as u16 + 4).min(area.height.saturating_sub(2));
    let rect = centered(width, height, area);

    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(
            if form.collections.is_empty() {
                format!(" {} ", form.title)
            } else {
                format!(
                    " {} ⇒ {} ",
                    form.title,
                    form.collections
                        .iter()
                        .map(|(_, label)| label.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
            Style::default().fg(ACCENT).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    // Widest label, so the values line up in a column; the value gets the
    // rest of the row and scrolls sideways when it is longer.
    let label_w = form
        .fields
        .iter()
        .map(|field| field.label.width())
        .max()
        .unwrap_or(0);
    let value_x = 2 + label_w + 2;
    let avail = usize::from(inner.width).saturating_sub(value_x);

    let mut lines: Vec<Line> = Vec::new();
    let mut cursor_col = 0;
    for (i, field) in form.fields.iter().enumerate() {
        let focused = i == form.focus;
        let prefix = if focused { "❯ " } else { "  " };
        let masked = field.secret && !form.reveal && !field.input.is_empty();
        let value = if masked {
            cursor_col = if focused {
                MASK.width().min(avail)
            } else {
                cursor_col
            };
            MASK.to_string()
        } else {
            let (shown, col) = field.input.view(avail);
            if focused {
                cursor_col = col;
            }
            shown
        };
        lines.push(Line::from(vec![
            Span::styled(
                prefix,
                Style::default().fg(if focused { ACCENT } else { DIM }),
            ),
            Span::styled(
                format!("{:<label_w$}", field.label),
                Style::default().fg(if focused { Color::White } else { DIM }),
            ),
            Span::raw("  "),
            Span::styled(
                value,
                Style::default().fg(if field.secret {
                    Color::Yellow
                } else {
                    Color::White
                }),
            ),
        ]));
    }

    // A form taller than the box scrolls to keep the focused field in view
    // (the hint line is dropped then to give the fields the room).
    let rows = usize::from(inner.height);
    let top = if lines.len() + 2 <= rows {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            if form.is_new() {
                "⏎ save   esc cancel   ⇥ next   ^R reveal   ^G generate   ⌥⏎ newline   ^O collections"
            } else {
                "⏎ save   esc cancel   ⇥ next   ^R reveal   ^G generate   ⌥⏎ newline   ^E editor"
            },
            Style::default().fg(DIM),
        )));
        0
    } else {
        (form.focus + 1).saturating_sub(rows.max(1))
    };

    f.render_widget(Paragraph::new(lines).scroll((top as u16, 0)), inner);

    // Place the cursor in the focused field.
    let x = inner.x + value_x as u16 + cursor_col as u16;
    let y = inner.y + (form.focus - top) as u16;
    f.set_cursor_position((x.min(inner.right().saturating_sub(1)), y));
}

fn render_settings(f: &mut Frame, view: &SettingsView, area: Rect) {
    let label_w = view
        .fields
        .iter()
        .map(|field| field.label.width())
        .max()
        .unwrap_or(0);
    let width = 72u16.min(area.width.saturating_sub(4));
    let height =
        (view.fields.len() as u16 + 4).min(area.height.saturating_sub(2));
    let rect = centered(width, height, area);

    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(
            " settings · password generation ",
            Style::default().fg(ACCENT).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    let avail = usize::from(inner.width).saturating_sub(2 + label_w + 2);
    let mut cursor_col = 0;
    let mut lines: Vec<Line> = Vec::new();
    for (i, field) in view.fields.iter().enumerate() {
        let focused = i == view.focus;
        let prefix = if focused { "❯ " } else { "  " };
        let value = match &field.value {
            SettingValue::Text(input) => {
                let (shown, col) = input.view(avail);
                if focused {
                    cursor_col = col;
                }
                shown
            }
            SettingValue::Toggle(true) => "[x]".to_string(),
            SettingValue::Toggle(false) => "[ ]".to_string(),
        };
        lines.push(Line::from(vec![
            Span::styled(
                prefix,
                Style::default().fg(if focused { ACCENT } else { DIM }),
            ),
            Span::styled(
                format!("{:<label_w$}", field.label),
                Style::default().fg(if focused { Color::White } else { DIM }),
            ),
            Span::raw("  "),
            Span::styled(value, Style::default().fg(Color::White)),
        ]));
    }
    // Keep the focused field in view when the panel is taller than the
    // terminal: two rows go to the blank line and the key hints.
    let rows = usize::from(inner.height).saturating_sub(2).max(1);
    let start = (view.focus + 1).saturating_sub(rows);
    let mut lines: Vec<Line> =
        lines.into_iter().skip(start).take(rows).collect();
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "⏎ save   esc cancel   ⇥ next   space toggle",
        Style::default().fg(DIM),
    )));

    f.render_widget(Paragraph::new(lines), inner);

    // Place the cursor in the focused field, only when it's editable text
    // (a toggle has nothing for the cursor to sit in).
    if let Some(field) = view.fields.get(view.focus) {
        if let SettingValue::Text(_) = &field.value {
            let x = inner.x + 2 + label_w as u16 + 2 + cursor_col as u16;
            let y = inner.y + (view.focus - start) as u16;
            f.set_cursor_position((
                x.min(inner.right().saturating_sub(1)),
                y,
            ));
        }
    }
}

fn render_prompt(f: &mut Frame, prompt: &Prompt, area: Rect) {
    // Widest label, so values line up in a column.
    let label_w = prompt
        .fields
        .iter()
        .map(|field| field.label.width())
        .max()
        .unwrap_or(0);
    let width = 72u16.min(area.width.saturating_sub(4));
    let height =
        (prompt.fields.len() as u16 + 4).min(area.height.saturating_sub(2));
    let rect = centered(width, height, area);

    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(
            format!(" {} ", prompt.title),
            Style::default().fg(ACCENT).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    let avail = usize::from(inner.width).saturating_sub(2 + label_w + 2);
    let mut cursor_col = 0;
    let mut lines: Vec<Line> = Vec::new();
    for (i, field) in prompt.fields.iter().enumerate() {
        let focused = i == prompt.focus;
        let prefix = if focused { "❯ " } else { "  " };
        let (shown, col) = if field.secret {
            // Bullets, never the characters.
            let n = field.input.value().chars().count();
            ("•".repeat(n.min(avail)), n.min(avail))
        } else {
            field.input.view(avail)
        };
        if focused {
            cursor_col = col;
        }
        lines.push(Line::from(vec![
            Span::styled(
                prefix,
                Style::default().fg(if focused { ACCENT } else { DIM }),
            ),
            Span::styled(
                format!("{:<label_w$}", field.label),
                Style::default().fg(if focused { Color::White } else { DIM }),
            ),
            Span::raw("  "),
            Span::styled(shown, Style::default().fg(Color::White)),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        prompt.hint,
        Style::default().fg(DIM),
    )));

    f.render_widget(Paragraph::new(lines), inner);

    // Cursor in the focused field.
    if prompt.focus < prompt.fields.len() {
        let x = inner.x + 2 + label_w as u16 + 2 + cursor_col as u16;
        let y = inner.y + prompt.focus as u16;
        f.set_cursor_position((x.min(inner.right().saturating_sub(1)), y));
    }
}

// A filterable single-select list overlay -- currently the two-step
// credential_source account/item picker (see `app::PickerKind`). The filter
// text sits on its own line (with the hardware cursor placed in it, same as
// a `Prompt` field) above the scrollable list of matching rows.
fn render_picker(f: &mut Frame, picker: &PickerView, area: Rect) {
    let width = 60u16.min(area.width.saturating_sub(4));
    let rows: Vec<_> = picker.rows().collect();
    // filter line + blank + hint + 2 border rows, plus up to 10 visible rows.
    let max_height = area.height.saturating_sub(2);
    let height =
        (rows.len().min(10) as u16 + 5).clamp(6.min(max_height), max_height);
    let rect = centered(width, height, area);

    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(
            format!(" {} ", picker.title),
            Style::default().fg(ACCENT).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    let list_height = inner.height.saturating_sub(3) as usize;
    // Keep the highlighted row in view by scrolling the window once the
    // list is taller than what fits.
    let scroll = picker
        .selected
        .saturating_sub(list_height.saturating_sub(1));

    let (filter_shown, filter_col) = picker
        .filter
        .view(usize::from(inner.width).saturating_sub(2));
    let mut lines: Vec<Line> = vec![Line::from(vec![
        Span::styled("❯ ", Style::default().fg(ACCENT)),
        Span::raw(filter_shown),
    ])];
    if rows.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no matches)",
            Style::default().fg(DIM),
        )));
    } else {
        let checks = picker.row_checks();
        for (row, (highlighted, item)) in
            rows.iter().enumerate().skip(scroll).take(list_height)
        {
            let prefix = if *highlighted { "❯ " } else { "  " };
            let tick = match checks.as_ref().and_then(|c| c.get(row)) {
                Some(true) => "[x] ",
                Some(false) => "[ ] ",
                None => "",
            };
            lines.push(Line::from(vec![
                Span::styled(
                    prefix,
                    Style::default().fg(if *highlighted {
                        ACCENT
                    } else {
                        DIM
                    }),
                ),
                Span::styled(
                    format!("{tick}{item}"),
                    Style::default().fg(if *highlighted {
                        Color::White
                    } else {
                        DIM
                    }),
                ),
            ]));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        picker.hint,
        Style::default().fg(DIM),
    )));

    f.render_widget(Paragraph::new(lines), inner);

    let x = inner.x + 2 + filter_col as u16;
    f.set_cursor_position((x.min(inner.right().saturating_sub(1)), inner.y));
}

fn render_confirm(f: &mut Frame, app: &App, area: Rect) {
    let name = app
        .current_search()
        .map_or_else(|| "this item".to_string(), |s| s.name.clone());
    let rect = centered(50, 5, area);
    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Red))
        .title(Span::styled(
            " delete item ",
            Style::default().fg(Color::Red).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let text = Text::from(vec![
        Line::from(vec![
            Span::raw("Delete "),
            Span::styled(
                format!("'{name}'"),
                Style::default().fg(Color::White).bold(),
            ),
            Span::raw("?"),
        ]),
        Line::raw(""),
        Line::from(Span::styled(
            "y delete · any other key cancels",
            Style::default().fg(DIM),
        )),
    ]);
    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
}

// Esc on an edit form that has unsaved changes: drawn over the form.
fn render_confirm_discard(f: &mut Frame, area: Rect) {
    let rect = centered(
        50.min(area.width.saturating_sub(2)),
        5.min(area.height),
        area,
    );
    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Yellow))
        .title(Span::styled(
            " unsaved changes ",
            Style::default().fg(Color::Yellow).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let text = Text::from(vec![
        Line::raw("Discard your changes?"),
        Line::raw(""),
        Line::from(Span::styled(
            "y discard · any other key keeps editing",
            Style::default().fg(DIM),
        )),
    ]);
    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
}

// The agent locked `name` out from under us (`rbw lock`/`stop-agent` run
// elsewhere, or `lock_timeout` firing) — see `App::poll_agent_lock`. Mirrors
// `render_confirm`'s layout; yellow rather than red since this isn't a
// destructive confirm, just a "reauthenticate to continue" notice.
fn render_locked_prompt(f: &mut Frame, name: &str, area: Rect) {
    let rect = centered(56, 6, area);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Yellow))
        .title(Span::styled(
            " account locked ",
            Style::default().fg(Color::Yellow).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let text = Text::from(vec![
        Line::from(vec![
            Span::styled(
                format!("'{name}'"),
                Style::default().fg(Color::White).bold(),
            ),
            Span::raw(" was locked by the agent."),
        ]),
        Line::raw("Cached secrets were cleared."),
        Line::raw(""),
        Line::from(Span::styled(
            "⏎/y unlock · q quit · any other key dismiss",
            Style::default().fg(DIM),
        )),
    ]);
    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
}

// A manually requested screen lock. Unlike the agent-lock recovery prompt,
// this cannot be dismissed: Enter/y drops out to pinentry, and q quits.
fn render_screen_locked(f: &mut Frame, name: &str, area: Rect) {
    let rect = centered(56, 6, area);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Yellow))
        .title(Span::styled(
            " screen locked ",
            Style::default().fg(Color::Yellow).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let text = Text::from(vec![
        Line::from(vec![
            Span::raw("The TUI for "),
            Span::styled(
                format!("'{name}'"),
                Style::default().fg(Color::White).bold(),
            ),
            Span::raw(" is locked."),
        ]),
        Line::raw("Enter the master password to continue."),
        Line::raw(""),
        Line::from(Span::styled(
            "⏎/y unlock · q quit",
            Style::default().fg(DIM),
        )),
    ]);
    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
}

// A sync discovered the account's refresh token is dead (`Error::
// SessionExpired`) -- the local vault is still unlocked and browsable, but
// talking to the server again needs a fresh interactive login rather than
// just re-unlocking. Mirrors `render_locked_prompt`'s layout and keybinds.
fn render_session_expired_prompt(f: &mut Frame, name: &str, area: Rect) {
    let rect = centered(56, 6, area);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Yellow))
        .title(Span::styled(
            " session expired ",
            Style::default().fg(Color::Yellow).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let text = Text::from(vec![
        Line::from(vec![
            Span::styled(
                format!("'{name}'"),
                Style::default().fg(Color::White).bold(),
            ),
            Span::raw("'s session with the server has expired."),
        ]),
        Line::raw("The vault is still readable; log in to sync again."),
        Line::raw(""),
        Line::from(Span::styled(
            "⏎/y log in · q quit · any other key dismiss",
            Style::default().fg(DIM),
        )),
    ]);
    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
}

fn render_confirm_clear_credential_source(
    f: &mut Frame,
    name: &str,
    area: Rect,
) {
    let rect = centered(60, 5, area);
    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Red))
        .title(Span::styled(
            " clear credential source ",
            Style::default().fg(Color::Red).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let text = Text::from(vec![
        Line::from(vec![
            Span::raw("Clear the credential_source link for "),
            Span::styled(
                format!("'{name}'"),
                Style::default().fg(Color::White).bold(),
            ),
            Span::raw("?"),
        ]),
        Line::raw(""),
        Line::from(Span::styled(
            "y confirm · n/esc cancel",
            Style::default().fg(DIM),
        )),
    ]);
    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
}

fn render_attachments(f: &mut Frame, view: &AttachmentView, area: Rect) {
    let max_height = area.height.saturating_sub(2);
    let height =
        (view.items.len() as u16 + 4).clamp(5.min(max_height), max_height);
    let rect = centered(64.min(area.width.saturating_sub(4)), height, area);
    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(
            " attachments ",
            Style::default().fg(ACCENT).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    let mut lines: Vec<Line> = Vec::new();
    for (i, item) in view.items.iter().enumerate() {
        let selected = i == view.selected;
        let prefix = if selected { "❯ " } else { "  " };
        let mut spans = vec![
            Span::styled(
                prefix,
                Style::default().fg(if selected { ACCENT } else { DIM }),
            ),
            Span::styled(
                item.name.clone(),
                Style::default().fg(if selected {
                    Color::White
                } else {
                    DIM
                }),
            ),
        ];
        if let Some(size) = &item.size {
            spans.push(Span::styled(
                format!("  ({size})"),
                Style::default().fg(DIM),
            ));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::raw(""));
    let hint = if view.pending_delete {
        Line::from(Span::styled(
            "press d again to confirm delete · any other key cancels",
            Style::default().fg(Color::Red).bold(),
        ))
    } else {
        Line::from(Span::styled(
            "⏎ download · a upload · d delete · esc cancel",
            Style::default().fg(DIM),
        ))
    };
    lines.push(hint);

    f.render_widget(Paragraph::new(lines), inner);
}

// The overlay rectangle of a list of `rows` rows: as tall as it needs within
// the area, at most `max_width` wide (less on a narrow terminal).
fn list_rect(area: Rect, rows: usize, max_width: u16) -> Rect {
    let max_height = area.height.saturating_sub(2);
    let height = (rows as u16 + 4).clamp(5.min(max_height), max_height);
    centered(max_width.min(area.width.saturating_sub(2)), height, area)
}

fn list_block(title: &str, border: Color) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border))
        .title(Span::styled(title, Style::default().fg(border).bold()))
}

// One row of a cursor list: the highlighted one in white with a marker.
fn cursor_line(selected: bool, text: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            if selected { "❯ " } else { "  " },
            Style::default().fg(if selected { ACCENT } else { DIM }),
        ),
        Span::styled(
            text,
            Style::default().fg(if selected { Color::White } else { DIM }),
        ),
    ])
}

fn render_item_settings(f: &mut Frame, view: &ItemSettingsView, area: Rect) {
    let rect = list_rect(area, view.len(), 72);
    f.render_widget(Clear, rect);
    let b = list_block(" item settings ", ACCENT);
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let mut lines: Vec<Line> = view
        .items
        .iter()
        .map(ItemSettingRow::line)
        .chain(view.references.iter().map(ReferenceRow::line))
        .enumerate()
        .map(|(i, line)| cursor_line(i == view.selected, line))
        .collect();
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "space switch / edit reference · ↑/↓ select · esc close",
        Style::default().fg(DIM),
    )));
    f.render_widget(Paragraph::new(lines), inner);
}

fn render_passkeys(f: &mut Frame, view: &PasskeyView, area: Rect) {
    let rect = list_rect(area, view.items.len(), 80);
    f.render_widget(Clear, rect);
    let b = list_block(" passkeys ", ACCENT);
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    let width = usize::from(inner.width).saturating_sub(2);
    // Keep the cursor in view; the last two rows are the blank and the hint.
    let visible = usize::from(inner.height).saturating_sub(2).max(1);
    let scroll = view.selected.saturating_sub(visible - 1);
    let mut lines: Vec<Line> = view
        .items
        .iter()
        .enumerate()
        .skip(scroll)
        .take(visible)
        .map(|(i, item)| cursor_line(i == view.selected, item.line(width)))
        .collect();
    lines.push(Line::raw(""));
    lines.push(if view.confirm {
        Line::from(Span::styled(
            "y delete this passkey · any other key cancels",
            Style::default().fg(Color::Red).bold(),
        ))
    } else {
        Line::from(Span::styled(
            "d delete · ↑/↓ select · esc close",
            Style::default().fg(DIM),
        ))
    });
    f.render_widget(Paragraph::new(lines), inner);
}

fn render_sends(f: &mut Frame, view: &SendsView, area: Rect) {
    let rect = list_rect(area, view.items.len().max(1), 100);
    f.render_widget(Clear, rect);
    let b = list_block(" Sends ", ACCENT);
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    let width = usize::from(inner.width).saturating_sub(2);
    let visible = usize::from(inner.height).saturating_sub(2).max(1);
    let scroll = view.selected.saturating_sub(visible - 1);
    let mut lines: Vec<Line> = if view.items.is_empty() {
        vec![Line::from(Span::styled(
            "  (no Sends)",
            Style::default().fg(DIM),
        ))]
    } else {
        view.items
            .iter()
            .enumerate()
            .skip(scroll)
            .take(visible)
            .map(|(i, item)| {
                cursor_line(i == view.selected, send_row(item, width))
            })
            .collect()
    };
    lines.push(Line::raw(""));
    lines.push(match view.items.get(view.selected) {
        Some(item) if view.confirm_delete => Line::from(Span::styled(
            format!(
                "delete '{}'? y deletes · any other key cancels",
                item.name
            ),
            Style::default().fg(Color::Red).bold(),
        )),
        _ => Line::from(Span::styled(
            "a new · f file · e edit · y link · d delete · esc close",
            Style::default().fg(DIM),
        )),
    });
    f.render_widget(Paragraph::new(lines), inner);
}

fn render_accounts(f: &mut Frame, view: &AccountsView, area: Rect) {
    // One extra line per account that shows a credential_source indicator.
    let linked = view
        .accounts
        .iter()
        .filter(|a| a.credential_source.is_some())
        .count() as u16;
    let max_height = area.height.saturating_sub(2);
    let height = (view.accounts.len() as u16 + linked + 5)
        .clamp(6.min(max_height), max_height);
    let rect = centered(70.min(area.width.saturating_sub(4)), height, area);
    f.render_widget(Clear, rect);
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(
            " accounts ",
            Style::default().fg(ACCENT).bold(),
        ));
    let inner = b.inner(rect);
    f.render_widget(b, rect);

    let mut lines: Vec<Line> = Vec::new();
    for (i, acct) in view.accounts.iter().enumerate() {
        let selected = i == view.selected;
        let prefix = if selected { "❯ " } else { "  " };
        let lock = if acct.unlocked { "🔓" } else { "🔒" };
        let primary = if acct.primary { " ⭐" } else { "" };
        let mut spans = vec![
            Span::styled(
                prefix,
                Style::default().fg(if selected { ACCENT } else { DIM }),
            ),
            Span::raw(format!("{lock} ")),
            Span::styled(
                acct.name.clone(),
                Style::default()
                    .fg(if selected { Color::White } else { DIM })
                    .bold(),
            ),
            Span::styled(primary, Style::default().fg(Color::Yellow)),
        ];
        if let Some(email) = &acct.email {
            spans.push(Span::styled(
                format!("  {email}"),
                Style::default().fg(DIM),
            ));
        }
        spans.push(Span::styled(
            format!("  ({})", acct.server),
            Style::default().fg(Color::Blue),
        ));
        lines.push(Line::from(spans));
        if let Some((source_account, source_item)) = &acct.credential_source {
            let linked = source_item.as_ref().map_or_else(
                || format!("{source_account}/(auto by URI)"),
                |item| format!("{source_account}/{item}"),
            );
            lines.push(Line::from(Span::styled(
                format!("      → linked to {linked}"),
                Style::default().fg(Color::Magenta).italic(),
            )));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "⏎/u unlock · s sync · p set primary · a add · l link · L unlink · esc close",
        Style::default().fg(DIM),
    )));

    f.render_widget(Paragraph::new(lines), inner);
}

fn render_help(f: &mut Frame, app: &App, area: Rect) {
    // Every currently-bound chord for `action`, joined for display — the
    // real resolved keymap (post `tui.keys` override), not the
    // hand-picked subset of built-in defaults the old hardcoded list here
    // showed. "type"/"u:/uri:/n:/f:/org:/col:" stay literal (search syntax,
    // not a keybinding), and "quit"'s trailing "esc" is the hardcoded
    // fallback in `App::handle_normal`, not a `Keymap`-resolved chord.
    let km = &app.keymap;
    let dc = |action: TuiAction| km.display_chords(action).join(" · ");

    let entries: Vec<(String, &str)> =
        vec![
        (
            "type".to_string(),
            "filter the list (search is always live)",
        ),
        (
            "  u:/uri:/n:/f:/org:/col:".to_string(),
            "scope a word to user/uri/name/folder/org/collection",
        ),
        (
            format!(
                "{} · {}",
                dc(TuiAction::MoveDown),
                dc(TuiAction::MoveUp)
            ),
            "move selection (works while searching)",
        ),
        (dc(TuiAction::ToggleSearch), "toggle search bar ↔ list"),
        (
            format!(
                "{} · {}",
                dc(TuiAction::JumpFirst),
                dc(TuiAction::JumpLast)
            ),
            "jump to top / bottom",
        ),
        (
            format!(
                "{} · {}",
                dc(TuiAction::ScrollDetailDown),
                dc(TuiAction::ScrollDetailUp)
            ),
            "scroll details",
        ),
        (dc(TuiAction::ToggleReveal), "reveal / hide secrets"),
        (dc(TuiAction::CopyPassword), "copy password"),
        (dc(TuiAction::CopyUsername), "copy username"),
        (dc(TuiAction::CopyTotp), "copy TOTP code"),
        (
            dc(TuiAction::CopyField),
            "pick any field to copy (card, keys, fields, notes, URLs)",
        ),
        (
            dc(TuiAction::ShowHistory),
            "password history: copy a previous password",
        ),
        (
            dc(TuiAction::OpenUri),
            "open URL in browser (asks when there are several)",
        ),
        (
            dc(TuiAction::OpenAttachments),
            "browse / download attachments",
        ),
        (dc(TuiAction::Sync), "sync with the server (any focus)"),
        (
            dc(TuiAction::LockScreen),
            "lock the TUI and require the master password",
        ),
        (dc(TuiAction::StartEdit), "edit item (inline form)"),
        (
            "  in the form".to_string(),
            "^G generate password · ⌥⏎/^J newline in notes",
        ),
        (
            dc(TuiAction::OpenEditor),
            "edit item in $EDITOR (any focus)",
        ),
        (
            dc(TuiAction::StartAdd),
            "add an item: login, card, identity, note, SSH key",
        ),
        (dc(TuiAction::MoveToFolder), "move item to a folder"),
        (
            dc(TuiAction::FollowPassword),
            "keep the login on another login's password (or stop)",
        ),
        (
            dc(TuiAction::EditCollections),
            "choose the collections of an organization item (⇥ ticks)",
        ),
        (
            dc(TuiAction::ShowPasskeys),
            "list the login's passkeys; delete one with a y",
        ),
        (
            dc(TuiAction::ItemSettings),
            "rbw's settings of the item (special custom fields)",
        ),
        (
            dc(TuiAction::OpenSends),
            "Sends: list, create text/file, edit, copy link, delete",
        ),
        (
            dc(TuiAction::OpenAccounts),
            "accounts: unlock / sync / set primary / link credential source",
        ),
        (
            dc(TuiAction::OpenSettings),
            "settings: password-gen policy, etc.",
        ),
        (dc(TuiAction::DeleteEntry), "delete item (moves it to the trash)"),
        (dc(TuiAction::RestoreEntry), "restore a trashed item"),
        (dc(TuiAction::ToggleArchived), "archive / unarchive item"),
        (
            dc(TuiAction::CycleArchivedFilter),
            "cycle archived visibility: hide / only / include",
        ),
        (
            dc(TuiAction::CycleTrashFilter),
            "cycle trash visibility: hide / only / include",
        ),
        (dc(TuiAction::Help), "this help"),
        (format!("{} · esc", dc(TuiAction::Quit)), "quit"),
    ];
    let lines: Vec<Line> = entries
        .into_iter()
        .map(|(k, v)| {
            Line::from(vec![
                Span::styled(
                    format!("  {k:<14}"),
                    Style::default().fg(ACCENT),
                ),
                Span::raw(v),
            ])
        })
        .collect();

    // Sized to its content, within the terminal; when it doesn't fit, the
    // rows scroll (see `App::handle_help`) and the title says so.
    let max_height = area.height.saturating_sub(2);
    let height = (lines.len() as u16 + 2).min(max_height);
    let rect = centered(80.min(area.width.saturating_sub(2)), height, area);
    f.render_widget(Clear, rect);
    let rows = usize::from(rect.height.saturating_sub(2));
    let overflow = lines.len().saturating_sub(rows);
    app.help_max_scroll
        .set(u16::try_from(overflow).unwrap_or(u16::MAX));
    let title = if overflow > 0 {
        " keybindings · ↑/↓ scroll "
    } else {
        " keybindings "
    };
    let b = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(title, Style::default().fg(ACCENT).bold()));
    let inner = b.inner(rect);
    f.render_widget(b, rect);
    let scroll = usize::from(app.help_scroll).min(overflow) as u16;
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)), inner);
}

#[cfg(test)]
mod test {
    use super::{
        detail_lines, detail_lines_with_scope, pane_at, render, status_hint,
        styled_ranges, totp_line, Pane, MATCH,
    };
    use crate::commands::{
        AttachmentMetadata, DecryptedCipher, DecryptedData, DecryptedField,
        DecryptedUri, TuiEntryScope,
    };
    use crate::tui::app::App;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::layout::Rect;
    use ratatui::Terminal;

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    // Render the current state to an off-screen buffer; panics (layout math,
    // out-of-bounds cursor) would fail the test. Draws at both a wide and a
    // narrow width to exercise the side-by-side and stacked layouts.
    fn draw(app: &App) {
        for (w, h) in [(80u16, 24u16), (48, 30)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| render(f, app)).unwrap();
        }
    }

    #[test]
    fn renders_all_modes_without_panicking() {
        use crate::tui::app::{AttachmentItem, AttachmentView, Mode};

        // Empty vault keeps the fixture trivial while still exercising the
        // full chrome, popups, and cursor placement.
        let mut app = App::new(
            crate::commands::TuiOpen {
                vaults: vec![crate::commands::TuiVault {
                    account: "default".to_string(),
                    db: rbw::db::Db::new(),
                    search: Vec::new(),
                }],
                locked: Vec::new(),
                multi: false,
            },
            None,
            None,
        );
        draw(&app); // opens focused on the live search bar

        press(&mut app, KeyCode::Char('x')); // type into the filter
        draw(&app);
        press(&mut app, KeyCode::Esc); // clear filter, stay in search

        press(&mut app, KeyCode::Tab); // hand off to the list
        press(&mut app, KeyCode::Char('a')); // item type picker
        draw(&app);
        press(&mut app, KeyCode::Enter); // add form + cursor
        draw(&app);
        press(&mut app, KeyCode::Tab); // next field
        draw(&app);
        press(&mut app, KeyCode::Esc); // close form

        press(&mut app, KeyCode::Char('?')); // help
        draw(&app);
        press(&mut app, KeyCode::Esc); // close help

        // Attachment picker overlay.
        app.mode = Mode::Attachments(AttachmentView {
            items: vec![AttachmentItem {
                id: "att-id".to_string(),
                name: "invoice.pdf".to_string(),
                size: Some("12.3 KB".to_string()),
            }],
            selected: 0,
            pending_delete: false,
        });
        draw(&app);

        // Text prompt overlay (add-account fields).
        app.mode = Mode::Prompt(crate::tui::app::Prompt::add_account());
        draw(&app);

        // Settings panel overlay (password-gen policy fields).
        app.mode = Mode::Settings(crate::tui::app::SettingsView::new(
            &rbw::config::PasswordGenPolicy::default(),
        ));
        draw(&app);

        // Accounts / settings panel overlay.
        app.mode = Mode::Accounts(crate::tui::app::AccountsView {
            accounts: vec![
                crate::commands::TuiAccount {
                    name: "personal".to_string(),
                    email: Some("me@example.com".to_string()),
                    server: "bitwarden.com".to_string(),
                    unlocked: true,
                    primary: true,
                    credential_source: None,
                },
                crate::commands::TuiAccount {
                    name: "work".to_string(),
                    email: Some("me@corp.com".to_string()),
                    server: "https://vault.corp.com".to_string(),
                    unlocked: false,
                    primary: false,
                    credential_source: Some((
                        "personal".to_string(),
                        Some("Work VPN master password".to_string()),
                    )),
                },
            ],
            selected: 0,
        });
        draw(&app);

        // Credential-source picker overlay, both with and without matching
        // items (the latter is the free-text-fallback state).
        app.mode = Mode::Picker(crate::tui::app::PickerView::new(
            "Link 'work' → item in 'personal'".to_string(),
            "type to filter · ↑/↓ select · blank/(auto by URI) = auto-detect · ⏎ save · esc cancel",
            vec![
                "(auto by URI)".to_string(),
                "GitHub".to_string(),
                "Work VPN".to_string(),
            ],
            Some("Work".to_string()),
            crate::tui::app::PickerKind::CredentialSourceItem {
                name: "work".to_string(),
                source_account: "personal".to_string(),
            },
        ));
        draw(&app);
        app.mode = Mode::Picker(crate::tui::app::PickerView::new(
            "Link 'work' → account".to_string(),
            "type to filter · ↑/↓ select · ⏎ next · esc cancel",
            vec![],
            None,
            crate::tui::app::PickerKind::CredentialSourceAccount {
                name: "work".to_string(),
            },
        ));
        draw(&app);

        // Multi-select collection picker, passkey list (also while
        // confirming), Sends list and the Send prompts.
        app.mode = Mode::Picker(crate::tui::app::PickerView::multi(
            "Collections".to_string(),
            "type to filter · ↑/↓ move · ⇥ tick/untick · ⏎ save · esc cancel",
            vec!["Ops".to_string(), "Finance".to_string()],
            vec![true, false],
            crate::tui::app::PickerKind::Collections {
                owner: 0,
                id: "x".to_string(),
                ids: vec!["1".to_string(), "2".to_string()],
            },
        ));
        draw(&app);
        let row = |rp: &str| crate::tui::app::PasskeyRow {
            credential_id: Some(rp.to_string()),
            rp: rp.to_string(),
            user: "octocat".to_string(),
            created: "2026-07-18".to_string(),
            counter: "3".to_string(),
        };
        for confirm in [false, true] {
            app.mode = Mode::Passkeys(crate::tui::app::PasskeyView {
                items: vec![row("github.com"), row("example.org")],
                selected: 1,
                confirm,
            });
            draw(&app);
        }
        let item = |name: &str| crate::sends::SendInfo {
            id: name.to_string(),
            access_id: "a".to_string(),
            name: name.to_string(),
            send_type: crate::sends::SendType::Text,
            disabled: false,
            has_password: true,
            hide_email: true,
            deletion_date: "2030-01-31T10:00:00Z".to_string(),
            expiration_date: None,
            access_count: 1,
            max_access_count: None,
            file_name: None,
            file_size: None,
            notes: None,
            text: Some("t".to_string()),
            hidden: false,
            url: "https://example.com/#/send/a/b".to_string(),
        };
        app.mode =
            Mode::Sends(crate::tui::app::SendsView::new(Vec::new(), 0));
        draw(&app);
        app.mode = Mode::Sends(crate::tui::app::SendsView::new(
            (0..40).map(|i| item(&format!("send number {i}"))).collect(),
            0,
        ));
        draw(&app);
        press(&mut app, KeyCode::Char('d')); // confirm line
        draw(&app);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('a')); // new text Send prompt
        draw(&app);
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Char('s')); // masked password field
        draw(&app);
        press(&mut app, KeyCode::Esc); // back to the list
        press(&mut app, KeyCode::Char('f')); // new file Send prompt
        draw(&app);

        // Agent lock-detection modal.
        app.mode = Mode::LockedPrompt("personal".to_string());
        draw(&app);

        // Manual screen-lock modal.
        app.mode = Mode::ScreenLocked("personal".to_string());
        draw(&app);

        // Expired-session modal.
        app.mode = Mode::SessionExpiredPrompt("personal".to_string());
        draw(&app);
    }

    // The Send password field shows bullets, and the Sends list fits a
    // narrow terminal (no row wider than the screen).
    #[test]
    fn send_prompt_masks_the_password_and_the_list_fits_narrow_screens() {
        use crate::tui::app::Mode;
        let mut app = App::new(
            crate::commands::TuiOpen {
                vaults: vec![crate::commands::TuiVault {
                    account: "default".to_string(),
                    db: rbw::db::Db::new(),
                    search: Vec::new(),
                }],
                locked: Vec::new(),
                multi: false,
            },
            None,
            None,
        );
        let text_of = |app: &App, w: u16, h: u16| {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            let done = terminal.draw(|f| render(f, app)).unwrap();
            done.buffer
                .content()
                .iter()
                .map(|c| c.symbol().to_string())
                .collect::<String>()
        };
        app.mode = Mode::Sends(crate::tui::app::SendsView::new(
            vec![crate::sends::SendInfo {
                id: "id".to_string(),
                access_id: "a".to_string(),
                name: "a rather long Send name to cut".to_string(),
                send_type: crate::sends::SendType::File,
                disabled: false,
                has_password: false,
                hide_email: true,
                deletion_date: "2030-01-31T10:00:00Z".to_string(),
                expiration_date: None,
                access_count: 1,
                max_access_count: Some(3),
                file_name: None,
                file_size: None,
                notes: None,
                text: None,
                hidden: false,
                url: String::new(),
            }],
            0,
        ));
        assert!(text_of(&app, 40, 12).contains("a rather"));
        press(&mut app, KeyCode::Char('a'));
        for _ in 0..3 {
            press(&mut app, KeyCode::Tab);
        }
        for c in "s3cret".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        let screen = text_of(&app, 80, 24);
        assert!(screen.contains("••••••"));
        assert!(!screen.contains("s3cret"));
    }

    #[test]
    fn detail_lines_cover_a_full_login() {
        let cipher = DecryptedCipher {
            id: "id".to_string(),
            folder: Some("Dev".to_string()),
            name: "GitHub".to_string(),
            data: DecryptedData::Login {
                username: Some("octocat".to_string()),
                password: Some("hunter2".to_string()),
                totp: None,
                uris: Some(vec![DecryptedUri {
                    uri: "https://github.com".to_string(),
                    match_type: None,
                }]),
                fido2_credentials: Vec::new(),
            },
            fields: vec![DecryptedField {
                name: Some("api-token".to_string()),
                value: Some("secret".to_string()),
                ty: Some(rbw::api::FieldType::Hidden),
                linked_id: None,
            }],
            notes: Some("line one\nline two".to_string()),
            history: Vec::new(),
            attachments: Vec::new(),
            attachment_metadata: AttachmentMetadata {
                attachment_count: 0,
            },
            archived: false,
            deleted: false,
            account: None,
            revision_date: None,
            reprompt: false,
        };

        // Masked: the password value must not appear in plain text.
        let masked = detail_lines(&cipher, false, "");
        let masked_text: String = masked
            .iter()
            .flat_map(|l| l.spans.iter())
            .map(|s| s.content.as_ref())
            .collect();
        assert!(masked_text.contains("octocat"));
        assert!(!masked_text.contains("hunter2"));

        // Revealed: the password value is shown.
        let shown = detail_lines(&cipher, true, "");
        let shown_text: String = shown
            .iter()
            .flat_map(|l| l.spans.iter())
            .map(|s| s.content.as_ref())
            .collect();
        assert!(shown_text.contains("hunter2"));

        // Username and password show an Alt-chord copy hint; unrelated
        // fields (uri, the hidden custom field) don't.
        assert!(masked_text.contains("(⌥u copy)"));
        assert!(masked_text.contains("(⌥p copy)"));
        assert_eq!(
            masked_text.matches("copy)").count(),
            2,
            "only username and password get a hint here (no totp)"
        );
    }

    #[test]
    fn detail_lines_show_organization_and_collections() {
        let cipher = DecryptedCipher {
            id: "id".to_string(),
            folder: None,
            name: "GitHub".to_string(),
            data: DecryptedData::SecureNote,
            fields: vec![],
            notes: None,
            history: vec![],
            attachments: vec![],
            attachment_metadata: AttachmentMetadata {
                attachment_count: 0,
            },
            archived: false,
            deleted: false,
            account: None,
            revision_date: None,
            reprompt: false,
        };
        let scope = TuiEntryScope {
            organization: Some("Acme".to_string()),
            collections: vec!["Production".to_string(), "Shared".to_string()],
            ..TuiEntryScope::default()
        };
        let text: String =
            detail_lines_with_scope(&cipher, false, "", Some(&scope))
                .iter()
                .flat_map(|line| line.spans.iter())
                .map(|span| span.content.as_ref())
                .collect();
        assert!(text.contains("org") && text.contains("Acme"));
        assert!(text.contains("collection") && text.contains("Production"));
        assert!(text.contains("collection") && text.contains("Shared"));
    }

    #[test]
    fn detail_lines_highlight_the_matched_field() {
        let cipher = DecryptedCipher {
            id: "id".to_string(),
            folder: Some("Dev".to_string()),
            name: "GitHub".to_string(),
            data: DecryptedData::Login {
                username: Some("octocat".to_string()),
                password: None,
                totp: None,
                uris: Some(vec![DecryptedUri {
                    uri: "https://github.com".to_string(),
                    match_type: None,
                }]),
                fido2_credentials: Vec::new(),
            },
            fields: vec![DecryptedField {
                name: Some("scope".to_string()),
                value: Some("repo-admin".to_string()),
                ty: None,
                linked_id: None,
            }],
            notes: Some("rotate this token yearly".to_string()),
            history: Vec::new(),
            attachments: Vec::new(),
            attachment_metadata: AttachmentMetadata {
                attachment_count: 0,
            },
            archived: false,
            deleted: false,
            account: None,
            revision_date: None,
            reprompt: false,
        };

        // A span whose content is exactly `text` and whose style carries the
        // match color — the marker `highlighted_spans` uses for a match.
        let has_highlight = |lines: &[super::Line<'_>], text: &str| {
            lines.iter().flat_map(|l| l.spans.iter()).any(|s| {
                s.content.as_ref() == text && s.style.fg == Some(MATCH)
            })
        };

        assert!(has_highlight(&detail_lines(&cipher, false, "n:git"), "Git"));
        assert!(has_highlight(&detail_lines(&cipher, false, "u:cat"), "cat"));
        assert!(has_highlight(
            &detail_lines(&cipher, false, "uri:github"),
            "github"
        ));
        assert!(has_highlight(&detail_lines(&cipher, false, "f:dev"), "Dev"));
        assert!(has_highlight(
            &detail_lines(&cipher, false, "field:admin"),
            "admin"
        ));
        assert!(has_highlight(
            &detail_lines(&cipher, false, "notes:yearly"),
            "yearly"
        ));

        // A scoped query with no field match highlights nothing.
        assert!(!has_highlight(
            &detail_lines(&cipher, false, "u:git"),
            "Git"
        ));
    }

    #[test]
    fn detail_lines_mark_a_matching_secret_without_revealing_it() {
        let cipher = DecryptedCipher {
            id: "id".to_string(),
            folder: None,
            name: "GitHub".to_string(),
            data: DecryptedData::Login {
                username: None,
                password: Some("correct-horse-battery".to_string()),
                totp: None,
                uris: None,
                fido2_credentials: Vec::new(),
            },
            fields: vec![],
            notes: None,
            history: Vec::new(),
            attachments: Vec::new(),
            attachment_metadata: AttachmentMetadata {
                attachment_count: 0,
            },
            archived: false,
            deleted: false,
            account: None,
            revision_date: None,
            reprompt: false,
        };

        let text_of = |lines: &[super::Line<'_>]| -> String {
            lines
                .iter()
                .flat_map(|l| l.spans.iter())
                .map(|s| s.content.as_ref())
                .collect()
        };

        // Masked + matching: the mask stays, but a red " *" marker is
        // appended — the actual value is never in the rendered text.
        let masked_match = detail_lines(&cipher, false, "battery");
        let masked_match_text = text_of(&masked_match);
        assert!(!masked_match_text.contains("correct-horse-battery"));
        assert!(masked_match.iter().flat_map(|l| l.spans.iter()).any(|s| {
            s.content.as_ref() == " *" && s.style.fg == Some(MATCH)
        }));

        // Masked, no match: no marker.
        let masked_no_match = detail_lines(&cipher, false, "nope");
        assert!(!masked_no_match
            .iter()
            .flat_map(|l| l.spans.iter())
            .any(|s| s.content.as_ref() == " *"));

        // Revealed + matching: the real value shows, highlighted like any
        // other field, no separate marker needed.
        let revealed = detail_lines(&cipher, true, "battery");
        assert!(text_of(&revealed).contains("correct-horse-battery"));
        assert!(revealed.iter().flat_map(|l| l.spans.iter()).any(|s| {
            s.content.as_ref() == "battery" && s.style.fg == Some(MATCH)
        }));
    }

    #[test]
    fn totp_line_masked_hint_names_the_alt_chord() {
        let masked = totp_line("JBSWY3DPEHPK3PXP", false);
        let masked_text: String =
            masked.spans.iter().map(|s| s.content.as_ref()).collect();
        // Names the chord that works from anywhere (search or list), not
        // the plain letter that only works from the list.
        assert!(masked_text.contains("(⌥t copy)"));
        assert!(!masked_text.contains("(t to copy)"));

        // Revealed shows the live code + countdown instead, no copy hint.
        let revealed = totp_line("JBSWY3DPEHPK3PXP", true);
        let revealed_text: String =
            revealed.spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(!revealed_text.contains("copy"));
    }

    // Wide terminal: list/detail sit side by side (list on the left), so a
    // click's pane is decided by which half of the width it falls in.
    #[test]
    fn pane_at_splits_left_right_on_a_wide_terminal() {
        let full = Rect::new(0, 0, 100, 30);
        assert_eq!(pane_at(full, 5, 5), Some(Pane::List));
        assert_eq!(pane_at(full, 99, 5), Some(Pane::Detail));
    }

    // Narrow terminal: layout stacks vertically with details on top, list
    // below, so the same x column can land in either pane depending on y.
    #[test]
    fn pane_at_splits_top_bottom_on_a_narrow_terminal() {
        let full = Rect::new(0, 0, 40, 30);
        assert_eq!(pane_at(full, 5, 2), Some(Pane::Detail));
        assert_eq!(pane_at(full, 5, 27), Some(Pane::List));
    }

    // The bottom two rows (search bar, status line) belong to neither pane.
    #[test]
    fn pane_at_is_none_below_the_main_area() {
        let full = Rect::new(0, 0, 100, 30);
        assert_eq!(pane_at(full, 5, 29), None);
    }

    // Builds an otherwise-trivial App (empty vault) around a given keymap,
    // so `status_hint` can be checked against a `tui.keys` override
    // without touching the real `~/.config/rbw/config.json`.
    fn app_with_keymap(keymap: crate::tui::keymap::Keymap) -> App {
        App::with_keymap(
            crate::commands::TuiOpen {
                vaults: vec![crate::commands::TuiVault {
                    account: "default".to_string(),
                    db: rbw::db::Db::new(),
                    search: Vec::new(),
                }],
                locked: Vec::new(),
                multi: false,
            },
            None,
            keymap,
            crate::commands::ArchivedFilter::Hide,
            crate::commands::TrashFilter::Hide,
            None,
        )
    }

    #[test]
    fn status_hint_normal_mode_reflects_an_overridden_binding() {
        use crate::tui::app::Mode;
        use crate::tui::keymap::Keymap;

        let mut overrides = std::collections::HashMap::new();
        overrides.insert("quit".to_string(), vec!["ctrl-q".to_string()]);
        let mut app = app_with_keymap(Keymap::resolve(&overrides));
        app.mode = Mode::Normal;

        let hint = status_hint(&app);
        assert!(
            hint.ends_with("^q quit"),
            "hint didn't show the overridden quit chord: {hint}"
        );
        // An action nobody overrode still shows its built-in default.
        assert!(
            hint.contains("e edit"),
            "hint lost an unrelated default: {hint}"
        );
    }

    #[test]
    fn status_hint_search_mode_skips_a_plain_char_override() {
        use crate::tui::keymap::Keymap;

        // `open_uri` overridden to a plain, unmodified "l" — a text-input
        // context (the search filter, which this hint is for) swallows
        // that before it ever reaches `action_for`, so the hint must not
        // claim it works there.
        let mut overrides = std::collections::HashMap::new();
        overrides.insert("openUri".to_string(), vec!["l".to_string()]);
        let app = app_with_keymap(Keymap::resolve(&overrides)); // starts in Mode::Search

        let hint = status_hint(&app);
        assert!(hint.contains("⌥p/⌥u/⌥t/? copy"), "hint was: {hint}");
    }

    fn plain_text(spans: &[ratatui::text::Span<'_>]) -> String {
        spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn styled_ranges_never_repeat_or_panic_on_bad_ranges() {
        use ratatui::style::Style;
        let base = Style::default();
        let hot = Style::default().fg(MATCH);
        // Overlapping, as `highlight_ranges` used to produce for "ab abc".
        let spans = styled_ranges("abcd", &[(0, 2), (0, 3)], base, hot);
        assert_eq!(plain_text(&spans), "abcd");
        // Out of order, adjacent and past the end.
        let spans =
            styled_ranges("abcd", &[(2, 3), (0, 2), (3, 99)], base, hot);
        assert!(plain_text(&spans).len() <= 4);
        // Inside a multi-byte character: skipped, not a panic.
        let spans = styled_ranges("aéb", &[(2, 3)], base, hot);
        assert_eq!(plain_text(&spans), "aéb");
        // Merged ranges paint each part once.
        let spans = styled_ranges(
            "abcd",
            &crate::commands::highlight_ranges(
                "ab abc",
                crate::commands::SearchField::Name,
                "abcd",
            ),
            base,
            hot,
        );
        assert_eq!(plain_text(&spans), "abcd");
        assert_eq!(spans[0].style, hot);
    }

    fn new_app() -> App {
        App::new(
            crate::commands::TuiOpen {
                vaults: vec![crate::commands::TuiVault {
                    account: "default".to_string(),
                    db: rbw::db::Db::new(),
                    search: Vec::new(),
                }],
                locked: Vec::new(),
                multi: false,
            },
            None,
            None,
        )
    }

    fn draw_at(app: &App, w: u16, h: u16) -> Terminal<TestBackend> {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| render(f, app)).unwrap();
        terminal
    }

    fn screen_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        buf.content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    #[test]
    fn help_fits_its_content_and_scrolls_on_a_small_terminal() {
        use crate::tui::app::Mode;
        let mut app = new_app();
        app.mode = Mode::Help;

        // Tall enough: everything shows, nothing to scroll.
        let terminal = draw_at(&app, 100, 45);
        assert_eq!(app.help_max_scroll.get(), 0);
        let text = screen_text(&terminal);
        assert!(text.contains("quit"));
        assert!(text.contains("restore a trashed item"));

        // Too short: scrollable, and the last entry appears once scrolled.
        let terminal = draw_at(&app, 100, 12);
        let max = app.help_max_scroll.get();
        assert!(max > 0);
        assert!(!screen_text(&terminal).contains("  this help"));
        app.help_scroll = max;
        let terminal = draw_at(&app, 100, 12);
        assert!(screen_text(&terminal).contains("quit"));

        // A tiny terminal doesn't panic either.
        draw_at(&app, 20, 4);
    }

    #[test]
    fn a_tall_form_scrolls_to_keep_the_focused_field_visible() {
        let mut app = new_app();
        press(&mut app, KeyCode::Tab); // to the list
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        // Identity: many fields.
        press(&mut app, KeyCode::Enter);
        // One lap over the identity form's 21 fields.
        for step in 0..21 {
            for (w, h) in [(80u16, 12u16), (40, 9), (80, 40)] {
                let mut terminal = draw_at(&app, w, h);
                let pos = terminal.get_cursor_position().unwrap();
                assert!(
                    pos.x < w && pos.y < h,
                    "cursor off screen at {step}"
                );
            }
            press(&mut app, KeyCode::Tab);
        }
        // Back on the first field after a full lap; Shift-Tab wraps to the
        // last one, whose label must be on screen on a short terminal.
        press(&mut app, KeyCode::BackTab);
        let terminal = draw_at(&app, 80, 12);
        assert!(screen_text(&terminal).contains("Notes"));
    }

    #[test]
    fn long_single_line_values_keep_the_cursor_on_screen() {
        let mut app = new_app();
        // Search bar.
        for c in "x".repeat(200).chars() {
            press(&mut app, KeyCode::Char(c));
        }
        let mut terminal = draw_at(&app, 40, 10);
        let pos = terminal.get_cursor_position().unwrap();
        assert!(pos.x < 40);
        // The tail of the text is what's visible, with the cursor after it.
        assert!(screen_text(&terminal).contains("xxxx"));

        // Edit form field.
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Enter);
        for c in "abcdefghij".repeat(20).chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Char('Z'));
        let mut terminal = draw_at(&app, 60, 20);
        let pos = terminal.get_cursor_position().unwrap();
        assert!(pos.x < 60);
        let text = screen_text(&terminal);
        // The end of the value (with the last typed character) shows.
        assert!(text.contains("jZ"), "{text}");
    }

    #[test]
    fn the_discard_and_delete_dialogs_render() {
        use crate::tui::app::Mode;
        let mut app = new_app();
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('q'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.mode, Mode::ConfirmDiscard(_)));
        let terminal = draw_at(&app, 80, 24);
        assert!(screen_text(&terminal).contains("Discard your changes?"));
        draw_at(&app, 30, 6);
        let hint = status_hint(&app);
        assert!(hint.contains("y discard"));

        app.mode = Mode::ConfirmDelete;
        assert!(status_hint(&app).contains("y delete"));
    }
}
