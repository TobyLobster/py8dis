; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Constants
crtc_screen_start_low                   = 13
inkey_key_colon                         = 183
inkey_key_shift                         = 255
inkey_key_slash                         = 151
inkey_key_space                         = 157
inkey_key_x                             = 189
inkey_key_z                             = 158
osbyte_inkey                            = 129
osbyte_reflect_keyboard_status_in_leds  = 118
osbyte_scan_keyboard_from_16            = 122

; Memory locations

; Zero page ($0000-$00ff)
count   = $0070
bits    = $0071
ptr     = $0072

; Hardware ($fc00-$feff)
crtc_address_register               = $fe00
crtc_register_data                  = $fe01
system_via_register_b               = $fe40
system_via_ddra                     = $fe43
system_via_register_a_no_handshake  = $fe4f

; MOS entry points ($ffb3-$fff9)
OSRDCH  = $ffe0
OSBYTE  = $fff4

    .org $2000

pydis_start:
start:
    ; Wait until the 'SPACE' key is pressed
    lda #osbyte_inkey                                                 ; 2000: a9 81       ..
    ldx #inkey_key_space                                              ; 2002: a2 9d       ..  ; X=inkey key value
    tay                                                               ; 2004: a8          .   ; Y=$81
    jsr OSBYTE                                                        ; 2005: 20 f4 ff     .. ; Is the 'SPACE' key pressed?
    bcc start                                                         ; 2008: 90 f6       ..
    ; Wait while the 'SHIFT' key is pressed
loop_c200a:
    lda #osbyte_inkey                                                 ; 200a: a9 81       ..
    ldx #inkey_key_shift                                              ; 200c: a2 ff       ..  ; X=inkey key value
    ldy #$ff                                                          ; 200e: a0 ff       ..
    jsr OSBYTE                                                        ; 2010: 20 f4 ff     .. ; Is the 'SHIFT' key pressed?
    cpx #0                                                            ; 2013: e0 00       ..  ; X and Y contain $ff if the key is pressed
    bne loop_c200a                                                    ; 2015: d0 f3       ..
    ; Wait until a key is pressed
loop_c2017:
    lda #osbyte_scan_keyboard_from_16                                 ; 2017: a9 7a       .z
    jsr OSBYTE                                                        ; 2019: 20 f4 ff     .. ; Keyboard scan starting from key 16
    cpx #$ff                                                          ; 201c: e0 ff       ..  ; X is key number if key is pressed, or $ff otherwise
    beq loop_c2017                                                    ; 201e: f0 f7       ..
    ; Wait until no key is pressed
loop_c2020:
    lda #osbyte_scan_keyboard_from_16                                 ; 2020: a9 7a       .z
    jsr OSBYTE                                                        ; 2022: 20 f4 ff     .. ; Keyboard scan starting from key 16
    cpx #$ff                                                          ; 2025: e0 ff       ..  ; X is key number if key is pressed, or $ff otherwise
    bne loop_c2020                                                    ; 2027: d0 f7       ..
    ; Wait until the 'SPACE' key is pressed
loop_c2029:
    ; Is the 'SPACE' key pressed? (reading the keyboard directly)
    ldx #$62 ; 'b'                                                    ; 2029: a2 62       .b
    jsr test_key_x                                                    ; 202b: 20 c3 20     .
    bpl loop_c2029                                                    ; 202e: 10 f9       ..
    ; Wait until a character other than 'J' is typed
loop_c2030:
    jsr OSRDCH                                                        ; 2030: 20 e0 ff     .. ; Read a character from the current input stream
    cmp #$4a ; 'J'                                                    ; 2033: c9 4a       .J  ; A=character read
    bne c203d                                                         ; 2035: d0 06       ..
    jsr sub_c20dd                                                     ; 2037: 20 dd 20     .
    jmp loop_c2030                                                    ; 203a: 4c 30 20    L0

c203d:
    ; Wait until 'Y' is typed
    lda #osbyte_inkey                                                 ; 203d: a9 81       ..
    ldx #$0a                                                          ; 203f: a2 0a       ..
    ldy #0                                                            ; 2041: a0 00       ..
    jsr OSBYTE                                                        ; 2043: 20 f4 ff     .. ; Wait for a key press within 10 centiseconds
    bcs c203d                                                         ; 2046: b0 f5       ..
; X is the ASCII value of the key pressed (assuming Y=0)
    cpx #$59 ; 'Y'                                                    ; 2048: e0 59       .Y
    bne c203d                                                         ; 204a: d0 f1       ..
    ; Wait until SPACE to '~' is typed
c204c:
    jsr OSRDCH                                                        ; 204c: 20 e0 ff     .. ; Read a character from the current input stream
    cmp #$20 ; ' '                                                    ; 204f: c9 20       .   ; A=character read
    bcc c204c                                                         ; 2051: 90 f9       ..
    cmp #$7f                                                          ; 2053: c9 7f       ..
    bcs c204c                                                         ; 2055: b0 f5       ..
    ; Wait until RETURN is typed
loop_c2057:
    lda #osbyte_reflect_keyboard_status_in_leds                       ; 2057: a9 76       .v
    jsr OSBYTE                                                        ; 2059: 20 f4 ff     .. ; Reflect keyboard status in keyboard LEDs
    jsr OSRDCH                                                        ; 205c: 20 e0 ff     .. ; Read a character from the current input stream
    cmp #$0d                                                          ; 205f: c9 0d       ..  ; A=character read
    bne loop_c2057                                                    ; 2061: d0 f4       ..
    lda #3                                                            ; 2063: a9 03       ..
    sta count                                                         ; 2065: 85 70       .p
    ; Test the 4 keys in the table at keys
loop_c2067:
    ldy count                                                         ; 2067: a4 70       .p
    ldx keys,y                                                        ; 2069: be 17 21    ..!
    ldy #$ff                                                          ; 206c: a0 ff       ..
    lda #osbyte_inkey                                                 ; 206e: a9 81       ..
    jsr OSBYTE                                                        ; 2070: 20 f4 ff     .. ; Read a specific key (or read machine type)
    cpx #$ff                                                          ; 2073: e0 ff       ..
    beq c207b                                                         ; 2075: f0 04       ..
    dec count                                                         ; 2077: c6 70       .p
    bpl loop_c2067                                                    ; 2079: 10 ec       ..
c207b:
    jsr sub_c20e4                                                     ; 207b: 20 e4 20     .
    ldx #crtc_screen_start_low                                        ; 207e: a2 0d       ..
    ; Set CRTC registers 0 to 13 from the table at crtc
loop_c2080:
    stx crtc_address_register                                         ; 2080: 8e 00 fe    ...
    lda crtc,x                                                        ; 2083: bd 22 21    ."!
    sta crtc_register_data                                            ; 2086: 8d 01 fe    ...
    dex                                                               ; 2089: ca          .
    bpl loop_c2080                                                    ; 208a: 10 f4       ..
    ldx #0                                                            ; 208c: a2 00       ..
    ; Set CRTC registers 10, 12 and 13 from the table of registers and values at pairs
loop_c208e:
    lda pairs,x                                                       ; 208e: bd 30 21    .0!
    sta crtc_address_register                                         ; 2091: 8d 00 fe    ...
    inx                                                               ; 2094: e8          .
    lda pairs,x                                                       ; 2095: bd 30 21    .0!
    sta crtc_register_data                                            ; 2098: 8d 01 fe    ...
    inx                                                               ; 209b: e8          .
    cpx #6                                                            ; 209c: e0 06       ..
    bne loop_c208e                                                    ; 209e: d0 ee       ..
    ldx #1                                                            ; 20a0: a2 01       ..
    ; Set CRTC registers 6 and 7 from the table at values (their numbers from the table at registers)
loop_c20a2:
    lda registers,x                                                   ; 20a2: bd 36 21    .6!
    sta crtc_address_register                                         ; 20a5: 8d 00 fe    ...
    lda values,x                                                      ; 20a8: bd 38 21    .8!
    sta crtc_register_data                                            ; 20ab: 8d 01 fe    ...
    dex                                                               ; 20ae: ca          .
    bpl loop_c20a2                                                    ; 20af: 10 f1       ..
    ldx #1                                                            ; 20b1: a2 01       ..
loop_c20b3:
    lda bad_registers,x                                               ; 20b3: bd 3a 21    .:!
    sta crtc_address_register                                         ; 20b6: 8d 00 fe    ...
    lda values,x                                                      ; 20b9: bd 38 21    .8!
    sta crtc_register_data                                            ; 20bc: 8d 01 fe    ...
    dex                                                               ; 20bf: ca          .
    bpl loop_c20b3                                                    ; 20c0: 10 f1       ..
    rts                                                               ; 20c2: 60          `

test_key_x:
    ; On Entry:
    ;     X: $62
    ; Test whether the key whose internal key number is in X is pressed (reading the
    ; keyboard directly: bit 7 of the System VIA's port A is set if it is)
    sei                                                               ; 20c3: 78          x
    ; Make bits 0 to 6 of System VIA port A outputs, and bit 7 an input
    lda #$7f                                                          ; 20c4: a9 7f       ..
    sta system_via_ddra                                               ; 20c6: 8d 43 fe    .C.
    ; Disable keyboard auto-scanning
    lda #3                                                            ; 20c9: a9 03       ..
    sta system_via_register_b                                         ; 20cb: 8d 40 fe    .@.
    ; Is the 'SPACE' key pressed? (reading the keyboard directly)
    stx system_via_register_a_no_handshake                            ; 20ce: 8e 4f fe    .O. ; X=$62
    lda system_via_register_a_no_handshake                            ; 20d1: ad 4f fe    .O.
    pha                                                               ; 20d4: 48          H
    ; Enable keyboard auto-scanning
    lda #$0b                                                          ; 20d5: a9 0b       ..
    sta system_via_register_b                                         ; 20d7: 8d 40 fe    .@.
    cli                                                               ; 20da: 58          X
    pla                                                               ; 20db: 68          h
    rts                                                               ; 20dc: 60          `

sub_c20dd:
    ; On Entry:
    ;     ptr and ptr+1 are inputs
    ldy #0                                                            ; 20dd: a0 00       ..
    lda (ptr),y                                                       ; 20df: b1 72       .r
    sta (ptr),y                                                       ; 20e1: 91 72       .r
    rts                                                               ; 20e3: 60          `

sub_c20e4:
    ldy #0                                                            ; 20e4: a0 00       ..
    sei                                                               ; 20e6: 78          x
    ; Make bits 0 to 6 of System VIA port A outputs, and bit 7 an input
    lda #$7f                                                          ; 20e7: a9 7f       ..
    sta system_via_ddra                                               ; 20e9: 8d 43 fe    .C.
    ; Disable keyboard auto-scanning
    lda #3                                                            ; 20ec: a9 03       ..
    sta system_via_register_b                                         ; 20ee: 8d 40 fe    .@.
    ldx #0                                                            ; 20f1: a2 00       ..
    ; Test the 3 keys in the table at key_bits (every 2nd byte)
loop_c20f3:
    lda key_bits,x                                                    ; 20f3: bd 1b 21    ..!
    cmp #$ff                                                          ; 20f6: c9 ff       ..
    beq c210e                                                         ; 20f8: f0 14       ..
    inx                                                               ; 20fa: e8          .
    sta system_via_register_a_no_handshake                            ; 20fb: 8d 4f fe    .O.
    lda system_via_register_a_no_handshake                            ; 20fe: ad 4f fe    .O.
    and #$80                                                          ; 2101: 29 80       ).
    beq c210a                                                         ; 2103: f0 05       ..
    tya                                                               ; 2105: 98          .
    ora key_bits,x                                                    ; 2106: 1d 1b 21    ..!
    tay                                                               ; 2109: a8          .
c210a:
    inx                                                               ; 210a: e8          .
    jmp loop_c20f3                                                    ; 210b: 4c f3 20    L.

c210e:
    ; Enable keyboard auto-scanning
    lda #$0b                                                          ; 210e: a9 0b       ..
    sta system_via_register_b                                         ; 2110: 8d 40 fe    .@.
    cli                                                               ; 2113: 58          X
    sty bits                                                          ; 2114: 84 71       .q
    rts                                                               ; 2116: 60          `

keys:
    .byte inkey_key_z                                                 ; 2117: 9e          .
    .byte inkey_key_x                                                 ; 2118: bd          .
    .byte inkey_key_colon                                             ; 2119: b7          .
    .byte inkey_key_slash                                             ; 211a: 97          .
key_bits:
    .byte 255 - inkey_key_z                                           ; 211b: 61          a
    .byte 1                                                           ; 211c: 01          .
    .byte 255 - inkey_key_x                                           ; 211d: 42          B
    .byte 2                                                           ; 211e: 02          .
    .byte 255 - inkey_key_space                                       ; 211f: 62          b
    .byte 4, $ff                                                      ; 2120: 04 ff       ..
; A table of 14 bytes, indexed by X (0 to 13), read at $2083
crtc:
    .byte $7f                                                         ; 2122: 7f          .   ; Set the horizontal total to 127 (CRTC register 0)
    .byte $50                                                         ; 2123: 50          P   ; Set the characters displayed per row to 80 (CRTC register 1)
    .byte $62                                                         ; 2124: 62          b   ; Set the horizontal sync position to 98 (CRTC register 2)
    .byte $28                                                         ; 2125: 28          (   ; Set the sync pulse widths to 40 (CRTC register 3)
    .byte $26                                                         ; 2126: 26          &   ; Set the vertical total to 38 (CRTC register 4)
    .byte 0                                                           ; 2127: 00          .   ; Set the vertical total adjust to 0 (CRTC register 5)
    .byte $20                                                         ; 2128: 20              ; Set the character rows displayed to 32 (CRTC register 6)
    .byte $22                                                         ; 2129: 22          "   ; Set the vertical sync position to 34 (CRTC register 7)
    .byte 1                                                           ; 212a: 01          .   ; Set the interlace and delay to 1 (CRTC register 8)
    .byte 7                                                           ; 212b: 07          .   ; Set the last scan line of each character row to 7 (CRTC register 9)
    .byte $67                                                         ; 212c: 67          g   ; Show a slow blinking cursor from scan line 7 (CRTC register 10 = 103)
    .byte 8                                                           ; 212d: 08          .   ; Set the cursor's last scan line to 8 (CRTC register 11)
    .byte 6                                                           ; 212e: 06          .   ; Set the screen start address (high byte) to 6 (CRTC register 12)
    .byte 0                                                           ; 212f: 00          .   ; Set the screen start address (low byte) to 0 (CRTC register 13)
; A table of 6 bytes, indexed by X (0 to 5), read at $208e and $2095
pairs:
    .byte $0a                                                         ; 2130: 0a          .
    .byte $20                                                         ; 2131: 20              ; Disable the cursor (CRTC register 10 = 32)
    .byte $0c                                                         ; 2132: 0c          .
    .byte 6                                                           ; 2133: 06          .   ; Set the screen start address (high byte) to 6 (CRTC register 12)
    .byte $0d                                                         ; 2134: 0d          .
    .byte 0                                                           ; 2135: 00          .   ; Set the screen start address (low byte) to 0 (CRTC register 13)
; A table of 2 bytes, indexed by X (0 or 1), read at $20a2
registers:
    .byte 6, 7                                                        ; 2136: 06 07       ..
; A table of 2 bytes, indexed by X (0 or 1), read at $20a8 and $20b9
values:
    .byte $1f                                                         ; 2138: 1f          .   ; Set the character rows displayed to 31 (CRTC register 6)
    .byte $22                                                         ; 2139: 22          "   ; Set the vertical sync position to 34 (CRTC register 7)
; A table of 2 bytes, indexed by X (0 or 1), read at $20b3
bad_registers:
    .byte $14, 6                                                      ; 213a: 14 06       ..
pydis_end:

.assert (255 - inkey_key_space) = $62, error, "Assertion failed: 255 - inkey_key_space = $62"
.assert (255 - inkey_key_x) = $42, error, "Assertion failed: 255 - inkey_key_x = $42"
.assert (255 - inkey_key_z) = $61, error, "Assertion failed: 255 - inkey_key_z = $61"

; Automatically generated labels:
;     c203d
;     c204c
;     c207b
;     c210a
;     c210e
;     loop_c200a
;     loop_c2017
;     loop_c2020
;     loop_c2029
;     loop_c2030
;     loop_c2057
;     loop_c2067
;     loop_c2080
;     loop_c208e
;     loop_c20a2
;     loop_c20b3
;     loop_c20f3
;     sub_c20dd
;     sub_c20e4

; Stats:
;
;     Total size (Code + Data) = 316 bytes
;     Code                     = 279 bytes (88%)
;     Data                     = 37 bytes (12%)
;
;     Number of instructions   = 128
;     Number of data bytes     = 37 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

