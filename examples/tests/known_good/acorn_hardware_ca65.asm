; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Constants
crtc_cursor_start       = 10
crtc_horz_displayed     = 1
crtc_screen_start_high  = 12
crtc_screen_start_low   = 13

; Memory locations

; Zero page ($0000-$00ff)
l0070       = $0070
l0071       = $0071
romsel_copy = $00f4

; User memory ($0e00-$7fff)
l2200   = $2200

; Hardware ($fc00-$feff)
crtc_address_register   = $fe00
crtc_register_data      = $fe01
video_ula_control       = $fe20
video_ula_palette       = $fe21
romsel                  = $fe30
system_via_register_b   = $fe40
system_via_ddrb         = $fe42
system_via_ddra         = $fe43
system_via_acr          = $fe4b
system_via_ifr          = $fe4d
system_via_ier          = $fe4e
user_via_t1c_l          = $fe64
user_via_t1c_h          = $fe65
user_via_t1l_l          = $fe66
user_via_t1l_h          = $fe67
user_via_t2c_l          = $fe68
user_via_t2c_h          = $fe69
user_via_acr            = $fe6b
user_via_ifr            = $fe6d
user_via_ier            = $fe6e

    .org $2000

pydis_start:
start:
    ; Disable the cursor (CRTC register 10 = 32)
    lda #crtc_cursor_start                                            ; 2000: a9 0a       ..
    sta crtc_address_register                                         ; 2002: 8d 00 fe    ...
    lda #$20 ; ' '                                                    ; 2005: a9 20       .
    sta crtc_register_data                                            ; 2007: 8d 01 fe    ...
    ; Set the screen start address (high byte) to A (CRTC register 12)
    ldx #crtc_screen_start_high                                       ; 200a: a2 0c       ..
    stx crtc_address_register                                         ; 200c: 8e 00 fe    ...
    lda l0071                                                         ; 200f: a5 71       .q
    sta crtc_register_data                                            ; 2011: 8d 01 fe    ...
    ; Set the screen start address (low byte) to Y (CRTC register 13)
    lda #crtc_screen_start_low                                        ; 2014: a9 0d       ..
    sta crtc_address_register                                         ; 2016: 8d 00 fe    ...
    ldy l0070                                                         ; 2019: a4 70       .p
    sty crtc_register_data                                            ; 201b: 8c 01 fe    ...
    ; Set the characters displayed per row to 0 (CRTC register 1)
    ldx #crtc_horz_displayed                                          ; 201e: a2 01       ..
    stx crtc_address_register                                         ; 2020: 8e 00 fe    ...
    ldx #0                                                            ; 2023: a2 00       ..
    stx crtc_register_data                                            ; 2025: 8e 01 fe    ...
    ; Set video ULA control: 80 columns, 2 MHz clock, cursor segment 0
    lda #$9c                                                          ; 2028: a9 9c       ..
    sta video_ula_control                                             ; 202a: 8d 20 fe    . .
    ; Set palette entry 0 to physical colour 0 (black)
    lda #7                                                            ; 202d: a9 07       ..
    sta video_ula_palette                                             ; 202f: 8d 21 fe    .!.
    ; Set palette entry 1 to physical colour 1 (red)
    lda #$16                                                          ; 2032: a9 16       ..
    sta video_ula_palette                                             ; 2034: 8d 21 fe    .!.
    ; Set palette entry 15 to physical colour 15 (flashing white and black)
    lda #$f8                                                          ; 2037: a9 f8       ..
    sta video_ula_palette                                             ; 2039: 8d 21 fe    .!.
    ; Page in sideways ROM 4
    lda #4                                                            ; 203c: a9 04       ..
    sta romsel_copy                                                   ; 203e: 85 f4       ..
    sta romsel                                                        ; 2040: 8d 30 fe    .0.
    ; Make System VIA port A all outputs
    lda #$ff                                                          ; 2043: a9 ff       ..
    sta system_via_ddra                                               ; 2045: 8d 43 fe    .C.
    ; Make bits 0 to 3 of System VIA port B outputs, and bits 4 to 7 inputs
    lda #$0f                                                          ; 2048: a9 0f       ..
    sta system_via_ddrb                                               ; 204a: 8d 42 fe    .B.
    ; Disable keyboard auto-scanning
    lda #3                                                            ; 204d: a9 03       ..
    sta system_via_register_b                                         ; 204f: 8d 40 fe    .@.
    ; Make bits 0 to 6 of System VIA port A outputs, and bit 7 an input
    lda #$7f                                                          ; 2052: a9 7f       ..
    sta system_via_ddra                                               ; 2054: 8d 43 fe    .C.
    ; Enable keyboard auto-scanning
    lda #$0b                                                          ; 2057: a9 0b       ..
    sta system_via_register_b                                         ; 2059: 8d 40 fe    .@.
    ; Enable the sound chip
    lda #0                                                            ; 205c: a9 00       ..
    sta system_via_register_b                                         ; 205e: 8d 40 fe    .@.
    ; Disable the sound chip
    lda #8                                                            ; 2061: a9 08       ..
    sta system_via_register_b                                         ; 2063: 8d 40 fe    .@.
    ; Set the screen start for hardware scrolling to $3000 (C0 = 1, C1 = 1)
    lda #$0c                                                          ; 2066: a9 0c       ..
    sta system_via_register_b                                         ; 2068: 8d 40 fe    .@.
    lda #$0d                                                          ; 206b: a9 0d       ..
    sta system_via_register_b                                         ; 206d: 8d 40 fe    .@.
    ; Turn the CAPS LOCK light on
    lda #6                                                            ; 2070: a9 06       ..
    sta system_via_register_b                                         ; 2072: 8d 40 fe    .@.
    ; Turn the SHIFT LOCK light off
    lda #$0f                                                          ; 2075: a9 0f       ..
    sta system_via_register_b                                         ; 2077: 8d 40 fe    .@.
    sei                                                               ; 207a: 78          x
    ; Disable all System VIA interrupts
    lda #$7f                                                          ; 207b: a9 7f       ..
    sta system_via_ier                                                ; 207d: 8d 4e fe    .N.
    ; Enable System VIA interrupts: vertical sync
    lda #$82                                                          ; 2080: a9 82       ..
    sta system_via_ier                                                ; 2082: 8d 4e fe    .N.
    ; Clear System VIA interrupt flags: vertical sync
    lda #2                                                            ; 2085: a9 02       ..
    sta system_via_ifr                                                ; 2087: 8d 4d fe    .M.
    ; Enable User VIA interrupts: timer 1
    lda #$c0                                                          ; 208a: a9 c0       ..
    sta user_via_ier                                                  ; 208c: 8d 6e fe    .n.
    ; Clear all User VIA interrupt flags
    lda #$7f                                                          ; 208f: a9 7f       ..
    sta user_via_ifr                                                  ; 2091: 8d 6d fe    .m.
    ; Disable User VIA interrupts: timers 1 and 2
    lda #$60 ; '`'                                                    ; 2094: a9 60       .`
    sta user_via_ier                                                  ; 2096: 8d 6e fe    .n.
    ; Set User VIA auxiliary control: timer 1 continuous, timer 2 one-shot
    lda #$40 ; '@'                                                    ; 2099: a9 40       .@
    sta user_via_acr                                                  ; 209b: 8d 6b fe    .k.
    ; Start User VIA timer 1 at 10000 (counting down at 1 MHz)
    lda #$10                                                          ; 209e: a9 10       ..
    sta user_via_t1c_l                                                ; 20a0: 8d 64 fe    .d.
    lda #$27 ; '''                                                    ; 20a3: a9 27       .'
    sta user_via_t1c_h                                                ; 20a5: 8d 65 fe    .e.
    ; Set User VIA timer 1's latch to 1000
    lda #$e8                                                          ; 20a8: a9 e8       ..
    sta user_via_t1l_l                                                ; 20aa: 8d 66 fe    .f.
    lda #3                                                            ; 20ad: a9 03       ..
    sta user_via_t1l_h                                                ; 20af: 8d 67 fe    .g.
    ; Start User VIA timer 2 at 65535 (counting down at 1 MHz)
    lda #$ff                                                          ; 20b2: a9 ff       ..
    sta user_via_t2c_l                                                ; 20b4: 8d 68 fe    .h.
    sta user_via_t2c_h                                                ; 20b7: 8d 69 fe    .i.
    ; Set System VIA auxiliary control: timer 1 continuous, with a square wave on PB7, timer 2 one-shot, port A latched, port B latched
    lda #$c3                                                          ; 20ba: a9 c3       ..
    sta system_via_acr                                                ; 20bc: 8d 4b fe    .K.
    cli                                                               ; 20bf: 58          X
    lda #2                                                            ; 20c0: a9 02       ..
    ; Wait until bit 1 of system_via_ifr is set (vertical sync)
; $20c2 referenced 1 time by $20c5
loop_c20c2:
    bit system_via_ifr                                                ; 20c2: 2c 4d fe    ,M.
    beq loop_c20c2                                                    ; 20c5: f0 fb       ..
    ; Wait until bit 6 of user_via_ifr is set (timer 1)
; $20c7 referenced 1 time by $20cc
loop_c20c7:
    lda user_via_ifr                                                  ; 20c7: ad 6d fe    .m.
    and #$40 ; '@'                                                    ; 20ca: 29 40       )@
    beq loop_c20c7                                                    ; 20cc: f0 f9       ..
    lda #$88                                                          ; 20ce: a9 88       ..
    sta user_via_t1c_l                                                ; 20d0: 8d 64 fe    .d.
    jsr return_1                                                      ; 20d3: 20 fb 20     .
    ; Start User VIA timer 1
    lda #$13                                                          ; 20d6: a9 13       ..
    sta user_via_t1c_h                                                ; 20d8: 8d 65 fe    .e.
    lda l0070                                                         ; 20db: a5 70       .p
    sta video_ula_palette                                             ; 20dd: 8d 21 fe    .!.
    ldx #crtc_screen_start_low                                        ; 20e0: a2 0d       ..
; $20e2 referenced 1 time by $20ec
loop_c20e2:
    lda l2200,x                                                       ; 20e2: bd 00 22    .."
    stx crtc_address_register                                         ; 20e5: 8e 00 fe    ...
    sta crtc_register_data                                            ; 20e8: 8d 01 fe    ...
    dex                                                               ; 20eb: ca          .
    bpl loop_c20e2                                                    ; 20ec: 10 f4       ..
    lda #crtc_cursor_start                                            ; 20ee: a9 0a       ..
    sta crtc_address_register                                         ; 20f0: 8d 00 fe    ...
    beq c20f5                                                         ; 20f3: f0 00       ..
; $20f5 referenced 1 time by $20f3
c20f5:
    lda #$20 ; ' '                                                    ; 20f5: a9 20       .
    sta crtc_register_data                                            ; 20f7: 8d 01 fe    ...
    rts                                                               ; 20fa: 60          `

; $20fb referenced 1 time by $20d3
return_1:
    rts                                                               ; 20fb: 60          `

pydis_end:


; Label references by decreasing frequency:
;     system_via_register_b:   8
;     crtc_address_register:   6
;     crtc_register_data:      6
;     video_ula_palette:       4
;     l0070:                   2
;     system_via_ddra:         2
;     system_via_ier:          2
;     system_via_ifr:          2
;     user_via_ier:            2
;     user_via_ifr:            2
;     user_via_t1c_h:          2
;     user_via_t1c_l:          2
;     c20f5:                   1
;     l0071:                   1
;     l2200:                   1
;     loop_c20c2:              1
;     loop_c20c7:              1
;     loop_c20e2:              1
;     return_1:                1
;     romsel:                  1
;     romsel_copy:             1
;     system_via_acr:          1
;     system_via_ddrb:         1
;     user_via_acr:            1
;     user_via_t1l_h:          1
;     user_via_t1l_l:          1
;     user_via_t2c_h:          1
;     user_via_t2c_l:          1
;     video_ula_control:       1

; Automatically generated labels:
;     c20f5
;     l0070
;     l0071
;     l2200
;     loop_c20c2
;     loop_c20c7
;     loop_c20e2
;     return_1

; Stats:
;
;     Total size (Code + Data) = 252 bytes
;     Code                     = 252 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 104
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

