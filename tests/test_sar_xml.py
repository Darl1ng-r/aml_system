import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

from routers.alerts import generate_sar_xml


def test_generate_sar_xml_valid_structure():
    """Verify generate_sar_xml outputs valid FinCEN SAR XML structure."""
    alert_id = uuid.uuid4()
    alert_data = (
        alert_id,
        "STRUCTURING_VELOCITY_24H",
        "CRITICAL",
        0.95,
        9900.00,
        "USD",
        datetime.now(UTC),
        "DE89370400440532013000",
        "Alice Schmidt",
        "US91280039201938210392",
        "Bob Jones"
    )
    justification = "Confirmed rapid structuring transfers below mandatory CTR reporting limit."

    xml_str = generate_sar_xml(alert_data, justification)

    assert isinstance(xml_str, str)
    assert xml_str.startswith("<SuspiciousActivityReport>")

    root = ET.fromstring(xml_str)
    assert root.tag == "SuspiciousActivityReport"

    header = root.find("Header")
    assert header is not None
    assert header.findtext("ReportID") == str(alert_id)
    assert header.find("FilingDate") is not None

    summary = root.find("ActivitySummary")
    assert summary is not None
    assert summary.findtext("Reason") == "STRUCTURING_VELOCITY_24H"
    assert summary.findtext("ThreatLevel") == "CRITICAL"
    assert summary.findtext("RiskScore") == "0.95"
    assert summary.findtext("Description") == justification

    transaction = root.find("Transaction")
    assert transaction is not None
    assert transaction.findtext("Amount") == "9900.0"
    assert transaction.findtext("Currency") == "USD"

    sender = transaction.find("Sender")
    assert sender is not None
    assert sender.findtext("AccountNumber") == "DE89370400440532013000"
    assert sender.findtext("OwnerName") == "Alice Schmidt"

    receiver = transaction.find("Receiver")
    assert receiver is not None
    assert receiver.findtext("AccountNumber") == "US91280039201938210392"
    assert receiver.findtext("OwnerName") == "Bob Jones"
