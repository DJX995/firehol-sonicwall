def parse_drop(text, version):
    """
    Parse Spamhaus DROP IPv4/IPv6 newline-delimited JSON.
    Validate every CIDR and fail on malformed source data.
    """

    result = []

    for lineno, line in enumerate(text.splitlines(), 1):

        line = line.strip()

        if not line:
            continue

        try:
            row = json.loads(line)

        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid Spamhaus JSON at line {lineno}: {exc}"
            ) from exc

        if not isinstance(row, dict):
            raise ValueError(
                f"Invalid Spamhaus record at line {lineno}"
            )

        # Spamhaus includes metadata records.
        if row.get("type") == "metadata":
            continue

        if "cidr" not in row:
            raise ValueError(
                f"Missing CIDR at Spamhaus line {lineno}"
            )

        try:
            network = ip.ip_network(
                row["cidr"],
                strict
