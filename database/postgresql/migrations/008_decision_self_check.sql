-- The column held a checklist the decision engine computes about its own output.
-- It was never a proof; the name now says what it is.
ALTER TABLE aipc.decisions RENAME COLUMN correctness_proof TO self_check;
