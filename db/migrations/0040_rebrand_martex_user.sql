-- Rebrand the default local break-glass admin account from ARTEX to Martex.
UPDATE users
SET username = 'Martex',
    display_name = 'Martex',
    updated_at = now()
WHERE lower(username) = 'artex'
  AND NOT EXISTS (SELECT 1 FROM users WHERE lower(username) = 'martex');
