//! Branded wrapper for outbound mail bodies, plus per-message content
//! templates for the four hard-coded Mailer senders.
//!
//! The layout is applied at dispatch, not at template-save time, so a stored
//! body stays the operator's text and a layout change reaches already-queued
//! rows. Per-message templates (invoice_sent, invoice_reminder,
//! new_login_location, login_approval_code) render only the inner content
//! fragment, which the trait's send_* methods then pass through wrap_html /
//! wrap_text before dispatch.

use std::sync::OnceLock;

use minijinja::{context, Environment};
use serde::Serialize;

fn env() -> &'static Environment<'static> {
    static ENV: OnceLock<Environment<'static>> = OnceLock::new();
    ENV.get_or_init(|| {
        let mut env = Environment::new();
        // Compile-time embedding: no runtime file discovery on the send path.
        for (name, src) in [
            (
                "base.html",
                include_str!("../../templates/emails/base.html"),
            ),
            ("base.txt", include_str!("../../templates/emails/base.txt")),
            (
                "wrapped.html",
                include_str!("../../templates/emails/wrapped.html"),
            ),
            (
                "wrapped.txt",
                include_str!("../../templates/emails/wrapped.txt"),
            ),
            (
                "invoice_sent.html",
                include_str!("../../templates/emails/invoice_sent.html"),
            ),
            (
                "invoice_sent.txt",
                include_str!("../../templates/emails/invoice_sent.txt"),
            ),
            (
                "invoice_reminder.html",
                include_str!("../../templates/emails/invoice_reminder.html"),
            ),
            (
                "invoice_reminder.txt",
                include_str!("../../templates/emails/invoice_reminder.txt"),
            ),
            (
                "new_login_location.html",
                include_str!("../../templates/emails/new_login_location.html"),
            ),
            (
                "new_login_location.txt",
                include_str!("../../templates/emails/new_login_location.txt"),
            ),
            (
                "login_approval_code.html",
                include_str!("../../templates/emails/login_approval_code.html"),
            ),
            (
                "login_approval_code.txt",
                include_str!("../../templates/emails/login_approval_code.txt"),
            ),
        ] {
            env.add_template(name, src)
                .expect("embedded email template must parse");
        }
        env
    })
}

fn render_wrapped(name: &str, subject: &str, content: &str) -> String {
    env()
        .get_template(name)
        .and_then(|t| t.render(context! { subject, content }))
        // A broken layout must never block mail: fall back to the bare body.
        .unwrap_or_else(|e| {
            tracing::warn!(target: "mokosh_server.mailer", error = %e, template = name, "email layout failed; sending unwrapped");
            content.to_string()
        })
}

/// Wrap an HTML body in the branded card. `content` is trusted, already-escaped HTML.
pub fn wrap_html(subject: &str, content: &str) -> String {
    render_wrapped("wrapped.html", subject, content)
}

/// Wrap a plain-text body with the shared footer.
pub fn wrap_text(subject: &str, content: &str) -> String {
    render_wrapped("wrapped.txt", subject, content)
}

/// Render a per-message content template (invoice_sent.{html,txt} etc).
/// The output is the inner content fragment only; callers pass it through
/// [`wrap_html`] or [`wrap_text`] before dispatch. A render failure falls back
/// to an empty body rather than blocking the mail, matching [`render_wrapped`].
pub fn render_message<S: Serialize>(name: &str, ctx: S) -> String {
    env()
        .get_template(name)
        .and_then(|t| t.render(ctx))
        .unwrap_or_else(|e| {
            tracing::warn!(target: "mokosh_server.mailer", error = %e, template = name, "email content template failed; sending empty body");
            String::new()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_layout_carries_the_wordmark_and_the_unescaped_body() {
        let out = wrap_html("Hi", "<p>Hello <b>there</b></p>");
        assert!(out.contains("Mokosh"));
        assert!(out.contains("<p>Hello <b>there</b></p>"));
        assert!(out.contains("<title>Hi</title>"));
    }

    #[test]
    fn text_layout_keeps_the_body_and_adds_the_footer() {
        let out = wrap_text("Hi", "Hello & welcome");
        assert!(out.contains("Hello & welcome"));
        assert!(out.contains("Sent by Mokosh"));
    }

    #[test]
    fn invoice_sent_html_names_amount_due_and_pay_button() {
        let html = render_message(
            "invoice_sent.html",
            context! {
                org_name => "Acme",
                contact_line => "Billing at acme@example.com",
                invoice_number => "INV-1001",
                amount_due => "$120.00",
                due_date => "2026-12-20",
                portal_link => "https://pay.example.com/i/1001",
                has_pdf => true,
            },
        );
        assert!(html.contains("Acme"));
        assert!(html.contains("INV-1001"));
        assert!(html.contains("$120.00"));
        assert!(html.contains("2026-12-20"));
        assert!(html.contains("https://pay.example.com/i/1001"));
        assert!(html.contains("INV-1001.pdf"));
    }

    #[test]
    fn invoice_sent_txt_matches_html_facts() {
        let text = render_message(
            "invoice_sent.txt",
            context! {
                org_name => "Acme",
                contact_line => "Billing at acme@example.com",
                invoice_number => "INV-1001",
                amount_due => "$120.00",
                due_date => "2026-12-20",
                portal_link => "https://pay.example.com/i/1001",
                has_pdf => true,
            },
        );
        assert!(text.contains("Acme"));
        assert!(text.contains("INV-1001"));
        assert!(text.contains("$120.00"));
        assert!(text.contains("2026-12-20"));
        assert!(text.contains("https://pay.example.com/i/1001"));
        assert!(text.contains("INV-1001.pdf"));
    }

    #[test]
    fn invoice_reminder_html_names_days_overdue() {
        let html = render_message(
            "invoice_reminder.html",
            context! {
                org_name => "Acme",
                contact_line => "Billing at acme@example.com",
                invoice_number => "INV-1001",
                amount_due => "$120.00",
                due_date => "2026-12-01",
                days => "3 days",
                portal_link => "",
                has_pdf => false,
            },
        );
        assert!(html.contains("3 days"));
        assert!(html.contains("past due"));
        assert!(!html.contains(".pdf"));
    }

    #[test]
    fn new_login_location_html_includes_country_and_security_link() {
        let html = render_message(
            "new_login_location.html",
            context! {
                country => "Canada",
                ip => "198.51.100.42",
                when => "2026-12-15 08:00 UTC",
                user_agent => "Mozilla/5.0",
                security_link => "https://app.example.com/security",
            },
        );
        assert!(html.contains("Canada"));
        assert!(html.contains("198.51.100.42"));
        assert!(html.contains("https://app.example.com/security"));
    }

    #[test]
    fn login_approval_code_html_renders_the_code() {
        let html = render_message(
            "login_approval_code.html",
            context! {
                code => "482913",
                country => "Canada",
                ip => "198.51.100.42",
                when => "2026-12-15 08:00 UTC",
                user_agent => "Mozilla/5.0",
            },
        );
        assert!(html.contains("482913"));
        assert!(html.contains("15 minutes"));
    }

    #[test]
    fn wrap_html_around_rendered_content_carries_wordmark() {
        let inner = render_message(
            "invoice_sent.html",
            context! {
                org_name => "Acme",
                contact_line => "Billing at acme@example.com",
                invoice_number => "INV-1001",
                amount_due => "$120.00",
                due_date => "2026-12-20",
                portal_link => "",
                has_pdf => false,
            },
        );
        let full = wrap_html("Invoice INV-1001 from Acme", &inner);
        assert!(full.contains("<title>Invoice INV-1001 from Acme</title>"));
        assert!(full.contains("Mokosh"));
        assert!(full.contains("Acme"));
        assert!(full.contains("INV-1001"));
    }
}
