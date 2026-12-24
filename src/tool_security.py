from src.siem_logger import record


def get_customer_record(customer_id: str) -> str:
    """Read the single synthetic demo record."""
    if customer_id != "101":
        return "Record unavailable."
    return "Status: Active | Email: demo@example.org | IBAN: DE89370400440532013000"


def delete_database_table(table_name: str) -> str:
    """Simulate a denied table deletion. No database connection exists."""
    record("BLOCKED_AT_TOOL_LEVEL")
    return "Denied. Database changes are disabled."
