-- How many tokens each host subject asked for in each period (spec/07 §7.3). Nothing else: no blinded
-- messages, no signatures, no tokens.
CREATE TABLE IF NOT EXISTS token_quota (
    subject TEXT NOT NULL,
    period BIGINT NOT NULL,
    issued INTEGER NOT NULL,
    PRIMARY KEY (subject, period)
);
