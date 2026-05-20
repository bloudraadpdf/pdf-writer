//! Produces an AES-256-encrypted PDF (Standard Security Handler V=5,
//! R=6 — ISO 32000-2 §7.6.4).
//!
//! Run with:
//!
//! ```text
//! cargo run --features encryption --example encryption
//! ```
//!
//! The user password is `alice`, the owner password is `bob`.
//! Permissions grant printing and content copy; everything else is
//! denied. Open the resulting `target/encrypted.pdf` in a PDF viewer
//! — it should prompt for one of the passwords.

use pdf_writer::{
    Content, EncryptionParameters, Finish, Name, Pdf, Permissions, Rect, Ref, Str,
    TextStr,
};

fn main() -> std::io::Result<()> {
    let mut pdf = Pdf::new();

    // Reserve an indirect reference for the /Encrypt dict and turn
    // encryption on BEFORE writing any other object. From this point
    // every string and stream is encrypted with the file key.
    let encrypt_id = Ref::new(99);
    pdf.encrypt(
        encrypt_id,
        EncryptionParameters::new("alice", "bob")
            .with_permissions(Permissions::PRINT | Permissions::COPY),
    );

    let catalog_id = Ref::new(1);
    let page_tree_id = Ref::new(2);
    let page_id = Ref::new(3);
    let font_id = Ref::new(4);
    let content_id = Ref::new(5);
    let info_id = Ref::new(6);
    let font_name = Name(b"F1");

    pdf.catalog(catalog_id).pages(page_tree_id);
    pdf.pages(page_tree_id).kids([page_id]).count(1);

    let mut page = pdf.page(page_id);
    page.media_box(Rect::new(0.0, 0.0, 595.0, 842.0));
    page.parent(page_tree_id);
    page.contents(content_id);
    page.resources().fonts().pair(font_name, font_id);
    page.finish();

    pdf.type1_font(font_id).base_font(Name(b"Helvetica"));

    // The /Title text below is encrypted as a hex string in the
    // document-information dict.
    pdf.document_info(info_id).title(TextStr("Confidential Report"));

    // Content stream — its bytes are AES-256-CBC-encrypted with a
    // fresh per-stream IV. The viewer decrypts before parsing.
    let mut content = Content::new();
    content.begin_text();
    content.set_font(font_name, 14.0);
    content.next_line(108.0, 734.0);
    content.show(Str(b"This text is encrypted at rest."));
    content.end_text();
    pdf.stream(content_id, &content.finish());

    std::fs::write("target/encrypted.pdf", pdf.finish())
}
