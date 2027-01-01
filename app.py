from pathlib import Path

import streamlit as st

from src.audit.repository import AuditRepository
from src.dashboard.audit_service import AuditReviewService
from src.dashboard.review_service import ReviewService


st.set_page_config(
    page_title="CipherSweep",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ CipherSweep")
st.caption("Privacy-first WhatsApp cleanup with human approval")

st.warning(
    "Review decisions are stored in a local audit database. "
    "This dashboard does not delete, archive, or modify WhatsApp messages."
)


@st.cache_resource
def get_review_service():
    return ReviewService()


@st.cache_resource
def get_audit_repository():
    return AuditRepository(Path('data') / 'audit.db')


@st.cache_resource
def get_audit_service():
    return AuditReviewService(get_audit_repository())


if "review_records" not in st.session_state:
    st.session_state.review_records = []


uploaded_file = st.file_uploader(
    "Upload a WhatsApp chat export (.txt)",
    type=["txt"],
)

if uploaded_file is not None:
    if st.button("Analyze messages", type="primary"):
        try:
            export_text = uploaded_file.getvalue().decode("utf-8-sig")

            with st.spinner("Scrubbing and analyzing messages locally..."):
                records = get_review_service().process_export(export_text)

            st.session_state.review_records = records
            st.success(f"Processed {len(records)} messages.")

        except UnicodeDecodeError:
            st.error("The uploaded file must be a valid UTF-8 text export.")
        except Exception:
            st.error(
                "The export could not be processed safely. "
                "No review decisions were created."
            )


records = st.session_state.review_records

if records:
    st.divider()
    st.subheader("Message review")

    categories = sorted({record.category for record in records})

    selected_categories = st.multiselect(
        "Filter by category",
        options=categories,
        default=categories,
    )

    minimum_confidence = st.slider(
        "Minimum confidence",
        min_value=0.0,
        max_value=1.0,
        value=0.0,
        step=0.05,
    )

    visible_records = [
        record
        for record in records
        if record.category in selected_categories
        and record.confidence >= minimum_confidence
    ]

    approved_count = sum(r.status == "approved" for r in records)
    rejected_count = sum(r.status == "rejected" for r in records)
    protected_count = sum(
        r.status in {"protected", "blocked"} for r in records
    )

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total messages", len(records))
    col2.metric("Approved", approved_count)
    col3.metric("Rejected", rejected_count)
    col4.metric("Protected / blocked", protected_count)

    st.caption(
        "Sender names are not displayed. Only scrubbed previews are shown."
    )

    for record in visible_records:
        with st.container(border=True):
            st.markdown(
                f"**{record.category}** · "
                f"Confidence: {record.confidence:.0%} · "
                f"Status: {record.status.title()}"
            )

            if record.timestamp:
                st.caption(record.timestamp)

            st.write(record.scrubbed_preview)
            st.caption(
                f"Reason: {record.classification_reason}"
            )
            st.caption(
                f"Safety: {record.safety_reason}"
            )
            st.caption(
                f"PII items redacted: {record.redaction_count}"
            )

            if record.eligible_for_review and record.status == "pending":
                approve_col, reject_col = st.columns(2)

                with approve_col:
                    if st.button(
                        "Approve recommendation",
                        key=f"approve-{record.message_id}",
                    ):
                        try:
                            updated_records, _ = get_audit_service().record_decision(
                                st.session_state.review_records,
                                record.message_id,
                                "approved",
                            )
                            st.session_state.review_records = updated_records
                            st.rerun()
                        except Exception:
                            st.error(
                                "The decision could not be safely recorded. "
                                "Your review state was not changed."
                            )

                with reject_col:
                    if st.button(
                        "Reject recommendation",
                        key=f"reject-{record.message_id}",
                    ):
                        try:
                            updated_records, _ = get_audit_service().record_decision(
                                st.session_state.review_records,
                                record.message_id,
                                "rejected",
                            )
                            st.session_state.review_records = updated_records
                            st.rerun()
                        except Exception:
                            st.error(
                                "The decision could not be safely recorded. "
                                "Your review state was not changed."
                            )

            elif not record.eligible_for_review:
                st.info("Protected: human approval is unavailable.")

            else:
                st.caption("Review decision recorded for this session.")

elif uploaded_file is None:
    st.info("Upload a WhatsApp .txt export to begin reviewing messages.")
else:
    st.info("No messages have been analyzed yet.")

st.divider()
st.caption(
    "CipherSweep · Local-first processing · Human-in-the-loop · "
    "No automatic deletion"
)
