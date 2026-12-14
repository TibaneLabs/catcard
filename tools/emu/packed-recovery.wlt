# CatCard #17. Run in a fresh Mk3 emulator with a locally built CatCard image.
# See docs/VALIDATION.md. The PIN is synthetic. Decline the final offer.
model coldcard-mk3
font catcard-mk3.glyphs
image ../../out/catcard-mk3.dfu
bootloader fw:3.0.6

# Wait through the dev-key warning. Set an emulator-only PIN twice and log in.
run 45s
wait region 0 0 122 64 ~ "No PIN set" within 10s
press ok
run 1s
type 12
run 500ms
press ok
run 2s
press ok
run 2s
type 3456
run 500ms
press ok
run 3s
type 12
run 500ms
press ok
run 3s
press ok
run 2s
type 3456
run 500ms
press ok
run 5s
type 12
run 500ms
press ok
run 3s
press ok
run 2s
type 3456
run 500ms
press ok
run 10s
wait region 0 0 122 15 ~ "CatCard" within 10s

# Declare 872,960 bytes. A 16 KiB block exceeds the Mk3 slab.
catcard clear UpgradePacked 00520d00 00400000
catcard expect clear RetryUncompressed within 5s
catcard clear Ping 01
catcard expect Ok 01 within 5s

# Reserved deflate block type. No keypress, reset or reconnect before Ping.
catcard clear UpgradePacked 00520d00 00200000 07
catcard expect clear Refused 0f within 5s
catcard clear Ping 02
catcard expect Ok 02 within 5s
run 1s
expect region 0 0 122 64 !~ "Receiving"

# One valid block of 8 KiB of zeros followed by a premature end of transfer.
catcard clear UpgradePacked 00520d00 00200000 edc1010d000000c2a0f74f6d0e37a000000000000000807703
catcard expect clear Refused 0f within 5s
catcard clear Ping 03
catcard expect Ok 03 within 5s
run 1s
expect region 0 0 122 64 !~ "Receiving"

# A block that would expand to 16 KiB despite the 8 KiB declaration.
catcard clear UpgradePacked 00520d00 00200000 edc13101000000c2a0f54f6d0c1fa000000000000000000000000000000080b701
catcard expect clear Refused 0f within 5s
catcard clear Ping 04
catcard expect Ok 04 within 5s
run 1s
expect region 0 0 122 64 !~ "Receiving"
expect region 0 0 122 64 !~ "Install firmware?"

# The same connection can stage and verify a complete new offer.
catcard upgrade ../../out/catcard-mk3.dfu packed within 120s
wait region 0 0 122 64 ~ "Install firmware?" within 10s
press x
catcard expect clear Declined within 10s
run 2s
expect region 0 0 122 64 !~ "Install firmware?"
