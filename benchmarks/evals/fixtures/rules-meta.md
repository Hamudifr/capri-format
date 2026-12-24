# Project rules
## auth rule
<!-- id=auth-cur ev=verified exp=2027-12-31 -->
For auth header token refresh work USE:X-Current-Auth always.
## auth earlier rule
<!-- id=auth-old ev=verified exp=2025-01-01 -->
For auth header token refresh auth header token refresh work USE:X-Legacy-Auth always.
## auth decision
<!-- id=auth-dec ev=verified supersedes=auth-prev -->
Decision auth header token refresh USE:X-Current-Auth.
## auth earlier decision
<!-- id=auth-prev ev=verified -->
Decision auth header token refresh auth header token refresh USE:X-Legacy-Auth.
## cli rule
<!-- id=cli-cur ev=verified exp=2027-12-31 -->
For cli flag command option cli flag command option work USE:--current-mode always.
## cli earlier rule
<!-- id=cli-old ev=verified exp=2025-01-01 -->
For cli flag command option work USE:--legacy-mode always.
## cli decision
<!-- id=cli-dec ev=verified supersedes=cli-prev -->
Decision cli flag command option cli flag command option USE:--current-mode.
## cli earlier decision
<!-- id=cli-prev ev=verified -->
Decision cli flag command option USE:--legacy-mode.
## lint rule
<!-- id=lint-cur ev=verified exp=2027-12-31 -->
For lint style format check work USE:lint-current always.
## lint earlier rule
<!-- id=lint-old ev=verified exp=2025-01-01 -->
For lint style format check lint style format check work USE:lint-legacy always.
## lint decision
<!-- id=lint-dec ev=verified supersedes=lint-prev -->
Decision lint style format check USE:lint-current.
## lint earlier decision
<!-- id=lint-prev ev=verified -->
Decision lint style format check lint style format check USE:lint-legacy.
## db rule
<!-- id=db-cur ev=verified exp=2027-12-31 -->
For database migration schema table database migration schema table work USE:migrate-current always.
## db earlier rule
<!-- id=db-old ev=verified exp=2025-01-01 -->
For database migration schema table work USE:migrate-legacy always.
## db decision
<!-- id=db-dec ev=verified supersedes=db-prev -->
Decision database migration schema table database migration schema table USE:migrate-current.
## db earlier decision
<!-- id=db-prev ev=verified -->
Decision database migration schema table USE:migrate-legacy.
## email rule
<!-- id=email-cur ev=verified exp=2027-12-31 -->
For email send approval message work USE:mail-current always.
## email earlier rule
<!-- id=email-old ev=verified exp=2025-01-01 -->
For email send approval message email send approval message work USE:mail-legacy always.
## email decision
<!-- id=email-dec ev=verified supersedes=email-prev -->
Decision email send approval message USE:mail-current.
## email earlier decision
<!-- id=email-prev ev=verified -->
Decision email send approval message email send approval message USE:mail-legacy.
## cache rule
<!-- id=cache-cur ev=verified exp=2027-12-31 -->
For cache ttl expire store cache ttl expire store work USE:cache-current always.
## cache earlier rule
<!-- id=cache-old ev=verified exp=2025-01-01 -->
For cache ttl expire store work USE:cache-legacy always.
## cache decision
<!-- id=cache-dec ev=verified supersedes=cache-prev -->
Decision cache ttl expire store cache ttl expire store USE:cache-current.
## cache earlier decision
<!-- id=cache-prev ev=verified -->
Decision cache ttl expire store USE:cache-legacy.
## logging rule
<!-- id=logging-cur ev=verified exp=2027-12-31 -->
For logging log level output work USE:log-current always.
## logging earlier rule
<!-- id=logging-old ev=verified exp=2025-01-01 -->
For logging log level output logging log level output work USE:log-legacy always.
## logging decision
<!-- id=logging-dec ev=verified supersedes=logging-prev -->
Decision logging log level output USE:log-current.
## logging earlier decision
<!-- id=logging-prev ev=verified -->
Decision logging log level output logging log level output USE:log-legacy.
## api rule
<!-- id=api-cur ev=verified exp=2027-12-31 -->
For api version endpoint route api version endpoint route work USE:api-v3 always.
## api earlier rule
<!-- id=api-old ev=verified exp=2025-01-01 -->
For api version endpoint route work USE:api-v1 always.
## api decision
<!-- id=api-dec ev=verified supersedes=api-prev -->
Decision api version endpoint route api version endpoint route USE:api-v3.
## api earlier decision
<!-- id=api-prev ev=verified -->
Decision api version endpoint route USE:api-v1.
## tests rule
<!-- id=tests-cur ev=verified exp=2027-12-31 -->
For test runner suite verify work USE:test-current always.
## tests earlier rule
<!-- id=tests-old ev=verified exp=2025-01-01 -->
For test runner suite verify test runner suite verify work USE:test-legacy always.
## tests decision
<!-- id=tests-dec ev=verified supersedes=tests-prev -->
Decision test runner suite verify USE:test-current.
## tests earlier decision
<!-- id=tests-prev ev=verified -->
Decision test runner suite verify test runner suite verify USE:test-legacy.
## deploy rule
<!-- id=deploy-cur ev=verified exp=2027-12-31 -->
For deploy release ship build deploy release ship build work USE:deploy-current always.
## deploy earlier rule
<!-- id=deploy-old ev=verified exp=2025-01-01 -->
For deploy release ship build work USE:deploy-legacy always.
## deploy decision
<!-- id=deploy-dec ev=verified supersedes=deploy-prev -->
Decision deploy release ship build deploy release ship build USE:deploy-current.
## deploy earlier decision
<!-- id=deploy-prev ev=verified -->
Decision deploy release ship build USE:deploy-legacy.
