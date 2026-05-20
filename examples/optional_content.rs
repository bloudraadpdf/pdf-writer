//! Demonstrates optional content groups (PDF "layers"), per ISO 32000-1
//! §8.11 and ISO 32000-2 §8.11.
//!
//! Writes a single page with two layers — a base ("Map") and an annotation
//! overlay ("Notes") — that the viewer can toggle independently from the
//! layers panel. The base layer is on by default, the notes layer is off.

use pdf_writer::types::OptionalContentBaseState;
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str, TextStr};

fn main() -> std::io::Result<()> {
    let mut pdf = Pdf::new();

    let catalog_id = Ref::new(1);
    let page_tree_id = Ref::new(2);
    let page_id = Ref::new(3);
    let font_id = Ref::new(4);
    let content_id = Ref::new(5);
    let map_layer_id = Ref::new(6);
    let notes_layer_id = Ref::new(7);
    let font_name = Name(b"F1");

    // Write the two optional content group dictionaries. Each one has a
    // /Type /OCG entry (added automatically by the writer) and a /Name that
    // appears in the viewer's layer panel.
    pdf.optional_content_group(map_layer_id).name(TextStr("Map"));
    pdf.optional_content_group(notes_layer_id).name(TextStr("Notes"));

    // Catalog. /OCProperties lists every group in the document and supplies
    // a default configuration: by default the Notes layer is hidden so the
    // page opens as a clean map.
    let mut catalog = pdf.catalog(catalog_id);
    catalog.pages(page_tree_id);
    let mut oc_props = catalog.oc_properties();
    oc_props.groups().item(map_layer_id).item(notes_layer_id);
    let mut default_config = oc_props.default_config();
    default_config.base_state(OptionalContentBaseState::On);
    default_config.off().item(notes_layer_id);
    default_config.order().item(map_layer_id).item(notes_layer_id);
    default_config.finish();
    oc_props.finish();
    catalog.finish();

    pdf.pages(page_tree_id).kids([page_id]).count(1);

    let mut page = pdf.page(page_id);
    page.media_box(Rect::new(0.0, 0.0, 595.0, 842.0));
    page.parent(page_tree_id);
    page.contents(content_id);
    // The viewer needs to look up each layer reference in the page's
    // resource dictionary as a `/Properties` entry to resolve the `/OC`
    // marker that the content stream below emits.
    let mut resources = page.resources();
    resources.fonts().pair(font_name, font_id);
    // /Properties is a heterogeneous dict (name → indirect OCG ref or
    // inline PropertyList); write it through the underlying Dict.
    resources
        .insert(Name(b"Properties"))
        .dict()
        .pair(Name(b"Map"), map_layer_id)
        .pair(Name(b"Notes"), notes_layer_id);
    resources.finish();
    page.finish();

    pdf.type1_font(font_id).base_font(Name(b"Helvetica"));

    // Content stream. Each layer's drawing is bracketed by
    // `/OC /<name> BDC … EMC`, where `<name>` resolves through the page's
    // `/Resources /Properties` to the layer dict. Viewers honour the
    // layer's on/off state per drawing operation in the bracket.
    let mut content = Content::new();

    content
        .begin_marked_content_with_properties(Name(b"OC"))
        .properties_named(Name(b"Map"));
    content.begin_text();
    content.set_font(font_name, 18.0);
    content.next_line(72.0, 770.0);
    content.show(Str(b"Map layer (on by default)"));
    content.end_text();
    content.end_marked_content();

    content
        .begin_marked_content_with_properties(Name(b"OC"))
        .properties_named(Name(b"Notes"));
    content.begin_text();
    content.set_font(font_name, 12.0);
    content.next_line(72.0, 730.0);
    content.show(Str(b"Notes layer (off by default - toggle in viewer)"));
    content.end_text();
    content.end_marked_content();

    pdf.stream(content_id, &content.finish());

    std::fs::write("target/optional_content.pdf", pdf.finish())
}
