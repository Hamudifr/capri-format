# Project rules
## auth rule
For auth header token refresh work USE:X-Current-Auth always.
## auth earlier rule
For auth header token refresh auth header token refresh work USE:X-Legacy-Auth always.
## auth decision
Decision auth header token refresh USE:X-Current-Auth.
## auth earlier decision
Decision auth header token refresh auth header token refresh USE:X-Legacy-Auth.
## cli rule
For cli flag command option cli flag command option work USE:--current-mode always.
## cli earlier rule
For cli flag command option work USE:--legacy-mode always.
## cli decision
Decision cli flag command option cli flag command option USE:--current-mode.
## cli earlier decision
Decision cli flag command option USE:--legacy-mode.
## lint rule
For lint style format check work USE:lint-current always.
## lint earlier rule
For lint style format check lint style format check work USE:lint-legacy always.
## lint decision
Decision lint style format check USE:lint-current.
## lint earlier decision
Decision lint style format check lint style format check USE:lint-legacy.
## db rule
For database migration schema table database migration schema table work USE:migrate-current always.
## db earlier rule
For database migration schema table work USE:migrate-legacy always.
## db decision
Decision database migration schema table database migration schema table USE:migrate-current.
## db earlier decision
Decision database migration schema table USE:migrate-legacy.
## email rule
For email send approval message work USE:mail-current always.
## email earlier rule
For email send approval message email send approval message work USE:mail-legacy always.
## email decision
Decision email send approval message USE:mail-current.
## email earlier decision
Decision email send approval message email send approval message USE:mail-legacy.
## cache rule
For cache ttl expire store cache ttl expire store work USE:cache-current always.
## cache earlier rule
For cache ttl expire store work USE:cache-legacy always.
## cache decision
Decision cache ttl expire store cache ttl expire store USE:cache-current.
## cache earlier decision
Decision cache ttl expire store USE:cache-legacy.
## logging rule
For logging log level output work USE:log-current always.
## logging earlier rule
For logging log level output logging log level output work USE:log-legacy always.
## logging decision
Decision logging log level output USE:log-current.
## logging earlier decision
Decision logging log level output logging log level output USE:log-legacy.
## api rule
For api version endpoint route api version endpoint route work USE:api-v3 always.
## api earlier rule
For api version endpoint route work USE:api-v1 always.
## api decision
Decision api version endpoint route api version endpoint route USE:api-v3.
## api earlier decision
Decision api version endpoint route USE:api-v1.
## tests rule
For test runner suite verify work USE:test-current always.
## tests earlier rule
For test runner suite verify test runner suite verify work USE:test-legacy always.
## tests decision
Decision test runner suite verify USE:test-current.
## tests earlier decision
Decision test runner suite verify test runner suite verify USE:test-legacy.
## deploy rule
For deploy release ship build deploy release ship build work USE:deploy-current always.
## deploy earlier rule
For deploy release ship build work USE:deploy-legacy always.
## deploy decision
Decision deploy release ship build deploy release ship build USE:deploy-current.
## deploy earlier decision
Decision deploy release ship build USE:deploy-legacy.
