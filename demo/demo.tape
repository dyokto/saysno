# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command.
Set Width 1280
Set Height 920
Require go

# Build out of sight. The marker is split with quotes so it only appears in
# the command's output, never in the typed line, or Wait would match the
# moment it was typed. A failed setup never prints it, so the render fails.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@300s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# A repository created after 2026-07-15 sends sub in the immutable-ID form,
# and a trust policy written for the name form stops matching. --at pins the
# clock saysno checks exp and nbf against, so every render is the same.
Type "saysno check --at 2026-12-04T09:00:00Z --policy aws/trust-name-form.json tokens/github-immutable.jwt"
Sleep 600ms
Enter
Wait
Sleep 6s
Hide
Type "clear"
Enter
Sleep 300ms
Show

# The fixed policy matches on repository_id and the immutable sub.
Type "saysno check --at 2026-12-04T09:00:00Z --policy aws/trust-immutable.json tokens/github-immutable.jwt"
Sleep 600ms
Enter
Wait
Sleep 4s

Hide
Type "demo_cleanup"
Enter
Wait
