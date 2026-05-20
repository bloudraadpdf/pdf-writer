//! Optional Content (layers), per ISO 32000-1 §8.11 and ISO 32000-2 §8.11.
//!
//! Optional content lets a PDF carry content that the viewer can show or hide
//! interactively. The viewer's "layers" panel maps directly onto the model:
//! every visible group is an [`OptionalContentGroup`] (an `/OCG` dict), the
//! catalog gathers them in an [`OptionalContentProperties`] dict, and a
//! marked-content sequence binds to one by placing the group's indirect
//! reference directly as a `/Properties` resource entry and naming it in an
//! `/OC ... BDC` sequence (PDF 1.5+).
//!
//! - [`OptionalContentGroup`] — a single layer (`/Type /OCG`).
//! - [`OptionalContentMembership`] — `/OCMD`: bind a marked-content sequence
//!   to a Boolean combination of groups via a visibility policy.
//! - [`OptionalContentProperties`] — `/OCProperties`: the catalog-level
//!   registry of all groups in the document plus the default configuration.
//! - [`OptionalContentConfiguration`] — `/D` or an entry in `/Configs`: which
//!   groups are visible, intent, display order, radio-button grouping.
//! - Usage dictionaries (`/Usage`) describe under which conditions a group
//!   should be visible. [`OptionalContentUsage`] starts the dict; each
//!   subdict has a dedicated writer ([`UsagePrint`], [`UsageView`],
//!   [`UsageExport`], [`UsageLanguage`], [`UsageZoom`], [`UsagePageElement`],
//!   [`UsageUser`], [`UsageCreatorInfo`]).
//! - Usage application dictionaries (entries in `/AS`) tie a group's
//!   visibility to a viewer event. [`UsageApplication`] writes one entry.

use super::*;
use crate::object::TextStrLike;

/// Writer for an _optional content group dictionary_. PDF 1.5+.
///
/// Describes a single layer that the viewer can toggle on or off. The dict's
/// `/Type` is set to `/OCG` automatically; `/Name` is required and supplied
/// via [`Self::name`].
///
/// This struct is created by [`Chunk::optional_content_group`].
pub struct OptionalContentGroup<'a> {
    dict: Dict<'a>,
}

writer!(OptionalContentGroup: |obj| {
    let mut dict = obj.dict();
    dict.pair(Name(b"Type"), Name(b"OCG"));
    Self { dict }
});

impl OptionalContentGroup<'_> {
    /// Write the `/Name` attribute. The text shown to the user in the
    /// viewer's layer panel. Required.
    pub fn name(&mut self, name: impl TextStrLike) -> &mut Self {
        self.pair(Name(b"Name"), name);
        self
    }

    /// Write the `/Intent` attribute as a single intent. The intent
    /// determines whether the group is treated as user-facing (`View`)
    /// or as design-time metadata (`Design`) — viewers only honour
    /// `View` groups by default. Defaults to `View` when omitted.
    pub fn intent(&mut self, intent: OptionalContentIntent) -> &mut Self {
        self.pair(Name(b"Intent"), intent.to_name());
        self
    }

    /// Start writing the `/Intent` attribute as an array. Use this when
    /// the group should be matched against more than one intent.
    pub fn intents(&mut self) -> TypedArray<'_, Name<'_>> {
        self.insert(Name(b"Intent")).array().typed()
    }

    /// Start writing the `/Usage` sub-dictionary. The viewer consults
    /// this dict when an [`UsageApplication`] entry in a
    /// [configuration](OptionalContentConfiguration) ties group
    /// visibility to a particular event (view, print, export).
    pub fn usage(&mut self) -> OptionalContentUsage<'_> {
        self.insert(Name(b"Usage")).start()
    }
}

deref!('a, OptionalContentGroup<'a> => Dict<'a>, dict);

/// Writer for an _optional content membership dictionary_. PDF 1.5+.
///
/// `/OCMD` lets a marked-content sequence depend on more than one group at
/// once — the group set is combined under a visibility policy (`/P`) or, in
/// PDF 1.6+, a Boolean visibility expression (`/VE`).
///
/// This struct is created by [`Chunk::optional_content_membership`].
pub struct OptionalContentMembership<'a> {
    dict: Dict<'a>,
}

writer!(OptionalContentMembership: |obj| {
    let mut dict = obj.dict();
    dict.pair(Name(b"Type"), Name(b"OCMD"));
    Self { dict }
});

impl OptionalContentMembership<'_> {
    /// Write the `/OCGs` attribute as a single group reference.
    pub fn group(&mut self, id: Ref) -> &mut Self {
        self.pair(Name(b"OCGs"), id);
        self
    }

    /// Start writing the `/OCGs` attribute as an array of group references.
    pub fn groups(&mut self) -> TypedArray<'_, Ref> {
        self.insert(Name(b"OCGs")).array().typed()
    }

    /// Write the `/P` (visibility policy) attribute. Defaults to
    /// [`OptionalContentMembershipPolicy::AnyOn`] when omitted.
    pub fn policy(&mut self, policy: OptionalContentMembershipPolicy) -> &mut Self {
        self.pair(Name(b"P"), policy.to_name());
        self
    }

    /// Start writing the `/VE` (visibility expression) attribute. PDF 1.6+.
    ///
    /// The expression is a nested array using the boolean operators `And`,
    /// `Or`, `Not` as the first element of each sub-array; group refs and
    /// nested expressions follow. When present, `/VE` overrides `/P`.
    pub fn visibility_expression(&mut self) -> Array<'_> {
        self.insert(Name(b"VE")).array()
    }
}

deref!('a, OptionalContentMembership<'a> => Dict<'a>, dict);

/// Writer for the catalog's `/OCProperties` dictionary. PDF 1.5+.
///
/// Holds the document's complete set of optional content groups plus the
/// default and any alternative [configurations](OptionalContentConfiguration).
/// Reachable from the catalog through
/// [`Catalog::oc_properties`](crate::writers::Catalog::oc_properties).
pub struct OptionalContentProperties<'a> {
    dict: Dict<'a>,
}

writer!(OptionalContentProperties: |obj| Self { dict: obj.dict() });

impl OptionalContentProperties<'_> {
    /// Start writing the `/OCGs` array — every optional content group
    /// referenced anywhere in the document must appear here exactly once.
    pub fn groups(&mut self) -> TypedArray<'_, Ref> {
        self.insert(Name(b"OCGs")).array().typed()
    }

    /// Start writing the `/D` default optional content configuration.
    /// Required whenever an `/OCProperties` dictionary is written
    /// (ISO 32000-2 Table 98).
    pub fn default_config(&mut self) -> OptionalContentConfiguration<'_> {
        self.insert(Name(b"D")).start()
    }

    /// Start writing the `/Configs` array of alternative configurations
    /// the viewer can switch between.
    pub fn alternative_configs(
        &mut self,
    ) -> TypedArray<'_, OptionalContentConfiguration<'_>> {
        self.insert(Name(b"Configs")).array().typed()
    }
}

deref!('a, OptionalContentProperties<'a> => Dict<'a>, dict);

/// Writer for an _optional content configuration dictionary_. PDF 1.5+.
///
/// Describes which groups are visible and how the viewer should present them.
/// One configuration is mandatory as the default (`/D` on
/// [`OptionalContentProperties`]); additional ones may live in `/Configs`
/// for users to switch between.
pub struct OptionalContentConfiguration<'a> {
    dict: Dict<'a>,
}

writer!(OptionalContentConfiguration: |obj| Self { dict: obj.dict() });

impl OptionalContentConfiguration<'_> {
    /// Write the `/Name` attribute — the human-readable name of the
    /// configuration shown in viewer UI. Only meaningful for entries in
    /// `/Configs`; the default config typically omits it.
    pub fn name(&mut self, name: impl TextStrLike) -> &mut Self {
        self.pair(Name(b"Name"), name);
        self
    }

    /// Write the `/Creator` attribute — the producer of the configuration.
    pub fn creator(&mut self, creator: impl TextStrLike) -> &mut Self {
        self.pair(Name(b"Creator"), creator);
        self
    }

    /// Write the `/BaseState` attribute — whether every group starts ON,
    /// OFF, or unchanged from its parent configuration. Defaults to
    /// [`OptionalContentBaseState::On`] when omitted; setting
    /// `BaseState` to `Unchanged` is only meaningful in `/Configs`
    /// entries that derive from another configuration.
    pub fn base_state(&mut self, state: OptionalContentBaseState) -> &mut Self {
        self.pair(Name(b"BaseState"), state.to_name());
        self
    }

    /// Start writing the `/ON` array of group references that should
    /// override `/BaseState` to be visible.
    pub fn on(&mut self) -> TypedArray<'_, Ref> {
        self.insert(Name(b"ON")).array().typed()
    }

    /// Start writing the `/OFF` array of group references that should
    /// override `/BaseState` to be hidden.
    pub fn off(&mut self) -> TypedArray<'_, Ref> {
        self.insert(Name(b"OFF")).array().typed()
    }

    /// Write the `/Intent` attribute as a single intent.
    pub fn intent(&mut self, intent: OptionalContentIntent) -> &mut Self {
        self.pair(Name(b"Intent"), intent.to_name());
        self
    }

    /// Start writing the `/Intent` attribute as an array of intents.
    pub fn intents(&mut self) -> TypedArray<'_, Name<'_>> {
        self.insert(Name(b"Intent")).array().typed()
    }

    /// Start writing the `/AS` array of usage application dictionaries —
    /// rules tying group visibility to viewer events (`View`, `Print`,
    /// `Export`).
    pub fn usage_applications(&mut self) -> TypedArray<'_, UsageApplication<'_>> {
        self.insert(Name(b"AS")).array().typed()
    }

    /// Start writing the `/Order` array — the hierarchical display order
    /// for the viewer's layer panel. Each item is either an OCG `Ref`,
    /// or a nested array whose first element may be a text-string label
    /// followed by OCG refs / further nested arrays.
    pub fn order(&mut self) -> Array<'_> {
        self.insert(Name(b"Order")).array()
    }

    /// Write the `/ListMode` attribute — whether the viewer's panel lists
    /// every group (`AllPages`) or only those whose content is visible on
    /// the current page (`VisiblePages`). Defaults to
    /// [`OptionalContentListMode::AllPages`] when omitted.
    pub fn list_mode(&mut self, mode: OptionalContentListMode) -> &mut Self {
        self.pair(Name(b"ListMode"), mode.to_name());
        self
    }

    /// Start writing the `/RBGroups` array — an array of arrays of OCG
    /// refs; each inner array is a radio-button set in which at most one
    /// group is on at a time.
    pub fn radio_button_groups(&mut self) -> TypedArray<'_, TypedArray<'_, Ref>> {
        self.insert(Name(b"RBGroups")).array().typed()
    }

    /// Start writing the `/Locked` array — groups whose state cannot be
    /// changed by the viewer's UI.
    pub fn locked(&mut self) -> TypedArray<'_, Ref> {
        self.insert(Name(b"Locked")).array().typed()
    }
}

deref!('a, OptionalContentConfiguration<'a> => Dict<'a>, dict);

/// Writer for a `/Usage` sub-dictionary on an [`OptionalContentGroup`].
/// PDF 1.5+.
///
/// Each entry is itself a small dictionary describing the conditions under
/// which the group should be on or off for a particular usage class. None of
/// the entries is required; the viewer consults only the entries the
/// configuration's `/AS` array refers to.
pub struct OptionalContentUsage<'a> {
    dict: Dict<'a>,
}

writer!(OptionalContentUsage: |obj| Self { dict: obj.dict() });

impl OptionalContentUsage<'_> {
    /// Start writing the `/CreatorInfo` sub-dict — application that
    /// created the group, plus an application-defined subtype.
    pub fn creator_info(&mut self) -> UsageCreatorInfo<'_> {
        self.insert(Name(b"CreatorInfo")).start()
    }

    /// Start writing the `/Language` sub-dict — visibility tied to the
    /// reader's language preferences.
    pub fn language(&mut self) -> UsageLanguage<'_> {
        self.insert(Name(b"Language")).start()
    }

    /// Start writing the `/Export` sub-dict — visibility when the file is
    /// exported to a non-PDF format.
    pub fn export(&mut self) -> UsageExport<'_> {
        self.insert(Name(b"Export")).start()
    }

    /// Start writing the `/Zoom` sub-dict — visibility tied to the
    /// reader's magnification.
    pub fn zoom(&mut self) -> UsageZoom<'_> {
        self.insert(Name(b"Zoom")).start()
    }

    /// Start writing the `/Print` sub-dict — visibility when printing.
    pub fn print(&mut self) -> UsagePrint<'_> {
        self.insert(Name(b"Print")).start()
    }

    /// Start writing the `/View` sub-dict — interactive on-screen
    /// visibility.
    pub fn view(&mut self) -> UsageView<'_> {
        self.insert(Name(b"View")).start()
    }

    /// Start writing the `/User` sub-dict — visibility tied to which
    /// user, role, or organisation is opening the file.
    pub fn user(&mut self) -> UsageUser<'_> {
        self.insert(Name(b"User")).start()
    }

    /// Start writing the `/PageElement` sub-dict — declares the group as
    /// a header, footer, foreground, or background page artifact.
    pub fn page_element(&mut self) -> UsagePageElement<'_> {
        self.insert(Name(b"PageElement")).start()
    }
}

deref!('a, OptionalContentUsage<'a> => Dict<'a>, dict);

/// Writer for the `/CreatorInfo` sub-dictionary of a `/Usage` dict.
pub struct UsageCreatorInfo<'a> {
    dict: Dict<'a>,
}

writer!(UsageCreatorInfo: |obj| Self { dict: obj.dict() });

impl UsageCreatorInfo<'_> {
    /// Write the `/Creator` attribute — name of the application that
    /// created the group.
    pub fn creator(&mut self, creator: impl TextStrLike) -> &mut Self {
        self.pair(Name(b"Creator"), creator);
        self
    }

    /// Write the `/Subtype` attribute — a creator-defined subtype that
    /// groups multiple OCGs from the same application together.
    pub fn subtype(&mut self, subtype: Name) -> &mut Self {
        self.pair(Name(b"Subtype"), subtype);
        self
    }
}

deref!('a, UsageCreatorInfo<'a> => Dict<'a>, dict);

/// Writer for the `/Language` sub-dictionary of a `/Usage` dict.
pub struct UsageLanguage<'a> {
    dict: Dict<'a>,
}

writer!(UsageLanguage: |obj| Self { dict: obj.dict() });

impl UsageLanguage<'_> {
    /// Write the `/Lang` attribute — an RFC 3066 language tag.
    pub fn lang(&mut self, lang: TextStr) -> &mut Self {
        self.pair(Name(b"Lang"), lang);
        self
    }

    /// Write the `/Preferred` attribute. When `true`, the group is shown
    /// only if the reader's preferred language matches `/Lang`; when
    /// `false` (or omitted), the group is shown when any of the reader's
    /// languages matches.
    pub fn preferred(&mut self, preferred: OptionalContentState) -> &mut Self {
        self.pair(Name(b"Preferred"), preferred.to_name());
        self
    }
}

deref!('a, UsageLanguage<'a> => Dict<'a>, dict);

/// Writer for the `/Export` sub-dictionary of a `/Usage` dict.
pub struct UsageExport<'a> {
    dict: Dict<'a>,
}

writer!(UsageExport: |obj| Self { dict: obj.dict() });

impl UsageExport<'_> {
    /// Write the `/ExportState` attribute — the group's visibility when
    /// the file is exported.
    pub fn export_state(&mut self, state: OptionalContentState) -> &mut Self {
        self.pair(Name(b"ExportState"), state.to_name());
        self
    }
}

deref!('a, UsageExport<'a> => Dict<'a>, dict);

/// Writer for the `/Zoom` sub-dictionary of a `/Usage` dict.
pub struct UsageZoom<'a> {
    dict: Dict<'a>,
}

writer!(UsageZoom: |obj| Self { dict: obj.dict() });

impl UsageZoom<'_> {
    /// Write the `/min` attribute — the magnification factor at or above
    /// which the group is shown. Defaults to 0 when omitted.
    pub fn min(&mut self, min: f32) -> &mut Self {
        self.pair(Name(b"min"), min);
        self
    }

    /// Write the `/max` attribute — the magnification factor below which
    /// the group is shown. Defaults to ∞ when omitted.
    pub fn max(&mut self, max: f32) -> &mut Self {
        self.pair(Name(b"max"), max);
        self
    }
}

deref!('a, UsageZoom<'a> => Dict<'a>, dict);

/// Writer for the `/Print` sub-dictionary of a `/Usage` dict.
pub struct UsagePrint<'a> {
    dict: Dict<'a>,
}

writer!(UsagePrint: |obj| Self { dict: obj.dict() });

impl UsagePrint<'_> {
    /// Write the `/Subtype` attribute — the kind of printing this rule
    /// targets (e.g. `Trapping`, `PrintersMarks`, `Watermark`).
    pub fn subtype(&mut self, subtype: Name) -> &mut Self {
        self.pair(Name(b"Subtype"), subtype);
        self
    }

    /// Write the `/PrintState` attribute — the group's visibility on
    /// printed output.
    pub fn print_state(&mut self, state: OptionalContentState) -> &mut Self {
        self.pair(Name(b"PrintState"), state.to_name());
        self
    }
}

deref!('a, UsagePrint<'a> => Dict<'a>, dict);

/// Writer for the `/View` sub-dictionary of a `/Usage` dict.
pub struct UsageView<'a> {
    dict: Dict<'a>,
}

writer!(UsageView: |obj| Self { dict: obj.dict() });

impl UsageView<'_> {
    /// Write the `/ViewState` attribute — the group's visibility on
    /// interactive on-screen viewing.
    pub fn view_state(&mut self, state: OptionalContentState) -> &mut Self {
        self.pair(Name(b"ViewState"), state.to_name());
        self
    }
}

deref!('a, UsageView<'a> => Dict<'a>, dict);

/// Writer for the `/User` sub-dictionary of a `/Usage` dict.
pub struct UsageUser<'a> {
    dict: Dict<'a>,
}

writer!(UsageUser: |obj| Self { dict: obj.dict() });

impl UsageUser<'_> {
    /// Write the `/Type` attribute — the kind of user identifier in
    /// `/Name`: individual, title, or organisation.
    pub fn kind(&mut self, kind: UsageUserKind) -> &mut Self {
        self.pair(Name(b"Type"), kind.to_name());
        self
    }

    /// Write the `/Name` attribute as a single text string.
    pub fn name(&mut self, name: impl TextStrLike) -> &mut Self {
        self.pair(Name(b"Name"), name);
        self
    }

    /// Start writing the `/Name` attribute as an array of text strings.
    pub fn names(&mut self) -> TypedArray<'_, TextStr<'_>> {
        self.insert(Name(b"Name")).array().typed()
    }
}

deref!('a, UsageUser<'a> => Dict<'a>, dict);

/// Writer for the `/PageElement` sub-dictionary of a `/Usage` dict.
pub struct UsagePageElement<'a> {
    dict: Dict<'a>,
}

writer!(UsagePageElement: |obj| Self { dict: obj.dict() });

impl UsagePageElement<'_> {
    /// Write the `/Subtype` attribute — which page-element role the group
    /// fills (header/footer, foreground, background, logo).
    pub fn subtype(&mut self, subtype: PageElementSubtype) -> &mut Self {
        self.pair(Name(b"Subtype"), subtype.to_name());
        self
    }
}

deref!('a, UsagePageElement<'a> => Dict<'a>, dict);

/// Writer for a _usage application dictionary_, an entry in the
/// `/AS` array of an [`OptionalContentConfiguration`]. PDF 1.5+.
///
/// Ties group visibility to a viewer event (`/Event`): the viewer looks
/// up the named sub-dict in `/Usage` on each listed group and applies the
/// computed visibility before that event.
pub struct UsageApplication<'a> {
    dict: Dict<'a>,
}

writer!(UsageApplication: |obj| Self { dict: obj.dict() });

impl UsageApplication<'_> {
    /// Write the `/Event` attribute — the event whose application of the
    /// usage entries this dict controls.
    pub fn event(&mut self, event: UsageEvent) -> &mut Self {
        self.pair(Name(b"Event"), event.to_name());
        self
    }

    /// Start writing the `/OCGs` array — the groups whose `/Usage`
    /// entries take effect at the named event.
    pub fn groups(&mut self) -> TypedArray<'_, Ref> {
        self.insert(Name(b"OCGs")).array().typed()
    }

    /// Start writing the `/Category` array — the names of the `/Usage`
    /// subdicts to consult on each group, in priority order.
    pub fn categories(&mut self) -> TypedArray<'_, Name<'_>> {
        self.insert(Name(b"Category")).array().typed()
    }
}

deref!('a, UsageApplication<'a> => Dict<'a>, dict);

/// `/Intent` entry on an [`OptionalContentGroup`] or
/// [`OptionalContentConfiguration`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum OptionalContentIntent {
    /// Group exists for the reader. The viewer respects the group's
    /// state when rendering. Default if `/Intent` is omitted.
    View,
    /// Group exists for design-time tooling. Conforming readers ignore
    /// these groups when rendering for users.
    Design,
}

impl OptionalContentIntent {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::View => Name(b"View"),
            Self::Design => Name(b"Design"),
        }
    }
}

/// `/BaseState` entry on an [`OptionalContentConfiguration`].
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash)]
pub enum OptionalContentBaseState {
    /// Every group starts visible; the `/OFF` array names exceptions.
    /// Default if `/BaseState` is omitted.
    #[default]
    On,
    /// Every group starts hidden; the `/ON` array names exceptions.
    Off,
    /// Group states are inherited unchanged from the parent
    /// configuration. Only meaningful for entries in `/Configs` that
    /// extend another configuration.
    Unchanged,
}

impl OptionalContentBaseState {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::On => Name(b"ON"),
            Self::Off => Name(b"OFF"),
            Self::Unchanged => Name(b"Unchanged"),
        }
    }
}

/// `/P` entry on an [`OptionalContentMembership`] — the rule combining
/// the membership's `/OCGs` into a single visibility decision.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash)]
pub enum OptionalContentMembershipPolicy {
    /// Visible only if every listed group is on.
    AllOn,
    /// Visible if any listed group is on. Default if `/P` is omitted.
    #[default]
    AnyOn,
    /// Visible if any listed group is off.
    AnyOff,
    /// Visible only if every listed group is off.
    AllOff,
}

impl OptionalContentMembershipPolicy {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::AllOn => Name(b"AllOn"),
            Self::AnyOn => Name(b"AnyOn"),
            Self::AnyOff => Name(b"AnyOff"),
            Self::AllOff => Name(b"AllOff"),
        }
    }
}

/// `/ListMode` entry on an [`OptionalContentConfiguration`].
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash)]
pub enum OptionalContentListMode {
    /// The viewer panel lists every group in the document.
    /// Default if `/ListMode` is omitted.
    #[default]
    AllPages,
    /// The viewer panel lists only groups whose content is visible on
    /// the current page.
    VisiblePages,
}

impl OptionalContentListMode {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::AllPages => Name(b"AllPages"),
            Self::VisiblePages => Name(b"VisiblePages"),
        }
    }
}

/// `/Event` entry on a [`UsageApplication`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum UsageEvent {
    /// Apply the listed usage entries before on-screen rendering.
    View,
    /// Apply the listed usage entries before printing.
    Print,
    /// Apply the listed usage entries before export to a non-PDF format.
    Export,
}

impl UsageEvent {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::View => Name(b"View"),
            Self::Print => Name(b"Print"),
            Self::Export => Name(b"Export"),
        }
    }
}

/// `/Type` entry on a [`UsageUser`] sub-dictionary.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum UsageUserKind {
    /// The name(s) identify individual users.
    Individual,
    /// The name(s) identify roles or job titles.
    Title,
    /// The name(s) identify organisations.
    Organization,
}

impl UsageUserKind {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::Individual => Name(b"Ind"),
            Self::Title => Name(b"Ttl"),
            Self::Organization => Name(b"Org"),
        }
    }
}

/// `/Subtype` entry on a [`UsagePageElement`] sub-dictionary.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum PageElementSubtype {
    /// Header or footer page artifact.
    HeaderFooter,
    /// Foreground page artifact (e.g. a watermark).
    Foreground,
    /// Background page artifact.
    Background,
    /// Logo page artifact.
    Logo,
}

impl PageElementSubtype {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::HeaderFooter => Name(b"HF"),
            Self::Foreground => Name(b"FG"),
            Self::Background => Name(b"BG"),
            Self::Logo => Name(b"L"),
        }
    }
}

/// The on/off state used by several `/Usage` sub-dictionary entries.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum OptionalContentState {
    /// Group is on under this rule.
    On,
    /// Group is off under this rule.
    Off,
}

impl OptionalContentState {
    pub(crate) fn to_name(self) -> Name<'static> {
        match self {
            Self::On => Name(b"ON"),
            Self::Off => Name(b"OFF"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_optional_content_group_minimal() {
        test_obj!(
            |obj| {
                let mut ocg: OptionalContentGroup = obj.start();
                ocg.name(TextStr("Layer 1"));
            },
            b"<<\n  /Type /OCG\n  /Name (Layer 1)\n>>",
        );
    }

    #[test]
    fn test_optional_content_group_with_intent_and_usage() {
        test_obj!(
            |obj| {
                let mut ocg: OptionalContentGroup = obj.start();
                ocg.name(TextStr("Print only")).intent(OptionalContentIntent::View);
                let mut usage = ocg.usage();
                usage.print().print_state(OptionalContentState::On);
                usage.view().view_state(OptionalContentState::Off);
            },
            b"<<",
            b"  /Type /OCG",
            b"  /Name (Print only)",
            b"  /Intent /View",
            b"  /Usage <<",
            b"    /Print <<",
            b"      /PrintState /ON",
            b"    >>",
            b"    /View <<",
            b"      /ViewState /OFF",
            b"    >>",
            b"  >>",
            b">>",
        );
    }

    #[test]
    fn test_optional_content_membership_default_policy() {
        test_obj!(
            |obj| {
                let mut ocmd: OptionalContentMembership = obj.start();
                ocmd.group(Ref::new(7));
            },
            b"<<\n  /Type /OCMD\n  /OCGs 7 0 R\n>>",
        );
    }

    #[test]
    fn test_optional_content_membership_with_policy_and_array() {
        test_obj!(
            |obj| {
                let mut ocmd: OptionalContentMembership = obj.start();
                ocmd.groups().item(Ref::new(7)).item(Ref::new(8));
                ocmd.policy(OptionalContentMembershipPolicy::AllOn);
            },
            b"<<",
            b"  /Type /OCMD",
            b"  /OCGs [7 0 R 8 0 R]",
            b"  /P /AllOn",
            b">>",
        );
    }

    #[test]
    fn test_optional_content_properties_with_default_config() {
        test_obj!(
            |obj| {
                let mut ocp: OptionalContentProperties = obj.start();
                ocp.groups().item(Ref::new(10)).item(Ref::new(11));
                let mut d = ocp.default_config();
                d.base_state(OptionalContentBaseState::Off);
                d.on().item(Ref::new(10));
                d.list_mode(OptionalContentListMode::AllPages);
            },
            b"<<",
            b"  /OCGs [10 0 R 11 0 R]",
            b"  /D <<",
            b"    /BaseState /OFF",
            b"    /ON [10 0 R]",
            b"    /ListMode /AllPages",
            b"  >>",
            b">>",
        );
    }

    #[test]
    fn test_optional_content_configuration_radio_button_groups() {
        test_obj!(
            |obj| {
                let mut cfg: OptionalContentConfiguration = obj.start();
                let mut rb = cfg.radio_button_groups();
                rb.push().item(Ref::new(1)).item(Ref::new(2));
                rb.push().item(Ref::new(3)).item(Ref::new(4));
            },
            b"<<",
            b"  /RBGroups [[1 0 R 2 0 R] [3 0 R 4 0 R]]",
            b">>",
        );
    }

    #[test]
    fn test_usage_application_view_event() {
        test_obj!(
            |obj| {
                let mut ua: UsageApplication = obj.start();
                ua.event(UsageEvent::View);
                ua.categories().item(Name(b"View"));
                ua.groups().item(Ref::new(1));
            },
            b"<<",
            b"  /Event /View",
            b"  /Category [/View]",
            b"  /OCGs [1 0 R]",
            b">>",
        );
    }

    #[test]
    fn test_usage_page_element_background() {
        test_obj!(
            |obj| {
                let mut pe: UsagePageElement = obj.start();
                pe.subtype(PageElementSubtype::Background);
            },
            b"<<\n  /Subtype /BG\n>>",
        );
    }
}
