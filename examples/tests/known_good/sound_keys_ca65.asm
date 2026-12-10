; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
volume  = $0070

; Hardware ($fc00-$feff)
system_via_register_b               = $fe40
system_via_ddra                     = $fe43
system_via_register_a_no_handshake  = $fe4f

    .org $2000

pydis_start:
start:
    ; Silence tone 1 (sound chip byte $9f)
    lda #$9f                                                          ; 2000: a9 9f       ..
    jsr write_a_to_sound_chip                                         ; 2002: 20 6d 20     m
    ; Silence tone 2 (sound chip byte $bf)
    lda #$bf                                                          ; 2005: a9 bf       ..
    jsr write_a_to_sound_chip                                         ; 2007: 20 6d 20     m
    ; Silence tone 3 (sound chip byte $df)
    lda #$df                                                          ; 200a: a9 df       ..
    jsr write_a_to_sound_chip                                         ; 200c: 20 6d 20     m
    ; Silence the noise (sound chip byte $ff)
    lda #$ff                                                          ; 200f: a9 ff       ..
    jsr write_a_to_sound_chip                                         ; 2011: 20 6d 20     m
    ; Set tone 1's volume to 15 out of 15 (sound chip byte $90)
    lda #$90                                                          ; 2014: a9 90       ..
    jsr write_a_to_sound_chip                                         ; 2016: 20 6d 20     m
    ; Set the low 4 bits of tone 1's pitch to 10 (sound chip byte $8a)
    lda #$8a                                                          ; 2019: a9 8a       ..
    jsr write_a_to_sound_chip                                         ; 201b: 20 6d 20     m
    ; Set the high 6 bits of the pitch to 12 (sound chip byte $0c)
    lda #$0c                                                          ; 201e: a9 0c       ..
    jsr write_a_to_sound_chip                                         ; 2020: 20 6d 20     m
    ; Set the noise to white noise at the medium rate (sound chip byte $e5)
    lda #$e5                                                          ; 2023: a9 e5       ..
    jsr write_a_to_sound_chip                                         ; 2025: 20 6d 20     m
    ; Set the noise to periodic noise at tone 3's frequency (sound chip byte $e3)
    lda #$e3                                                          ; 2028: a9 e3       ..
    jsr write_a_to_sound_chip                                         ; 202a: 20 6d 20     m
    lda volume                                                        ; 202d: a5 70       .p
    jsr write_a_to_sound_chip                                         ; 202f: 20 6d 20     m
    ; Is the 'SPACE' key pressed? (reading the keyboard directly)
    ldx #$62 ; 'b'                                                    ; 2032: a2 62       .b
    jsr test_key_x                                                    ; 2034: 20 86 20     .
    ; Is the 'Z' key pressed? (reading the keyboard directly)
    ldx #$61 ; 'a'                                                    ; 2037: a2 61       .a
    jsr test_key_x                                                    ; 2039: 20 86 20     .
    sei                                                               ; 203c: 78          x
    ; Make System VIA port A all outputs
    lda #$ff                                                          ; 203d: a9 ff       ..
    sta system_via_ddra                                               ; 203f: 8d 43 fe    .C.
    ; Silence tone 3 (sound chip byte $df)
    lda #$df                                                          ; 2042: a9 df       ..
    sta system_via_register_a_no_handshake                            ; 2044: 8d 4f fe    .O.
    lda #0                                                            ; 2047: a9 00       ..
    sta system_via_register_b                                         ; 2049: 8d 40 fe    .@.
    ; Disable the sound chip
    lda #8                                                            ; 204c: a9 08       ..
    sta system_via_register_b                                         ; 204e: 8d 40 fe    .@.
    ; Make bits 0 to 6 of System VIA port A outputs, and bit 7 an input
    lda #$7f                                                          ; 2051: a9 7f       ..
    sta system_via_ddra                                               ; 2053: 8d 43 fe    .C.
    ; Disable keyboard auto-scanning
    lda #3                                                            ; 2056: a9 03       ..
    sta system_via_register_b                                         ; 2058: 8d 40 fe    .@.
    ; Is the 'ESCAPE' key pressed? (reading the keyboard directly)
    lda #$70 ; 'p'                                                    ; 205b: a9 70       .p
    sta system_via_register_a_no_handshake                            ; 205d: 8d 4f fe    .O.
    lda system_via_register_a_no_handshake                            ; 2060: ad 4f fe    .O.
    ; Enable keyboard auto-scanning
    ldx #$0b                                                          ; 2063: a2 0b       ..
    stx system_via_register_b                                         ; 2065: 8e 40 fe    .@.
    cli                                                               ; 2068: 58          X
    jsr sub_c209f                                                     ; 2069: 20 9f 20     .
    rts                                                               ; 206c: 60          `

write_a_to_sound_chip:
    ; On Entry:
    ;     A is an input
    ; Write A to the sound chip (SN76489)
    pha                                                               ; 206d: 48          H
    ; Make System VIA port A all outputs
    lda #$ff                                                          ; 206e: a9 ff       ..
    sta system_via_ddra                                               ; 2070: 8d 43 fe    .C.
    pla                                                               ; 2073: 68          h
    sta system_via_register_a_no_handshake                            ; 2074: 8d 4f fe    .O.
    pha                                                               ; 2077: 48          H
    ; Enable the sound chip
    lda #0                                                            ; 2078: a9 00       ..
    sta system_via_register_b                                         ; 207a: 8d 40 fe    .@.
    nop                                                               ; 207d: ea          .
    nop                                                               ; 207e: ea          .
    ; Disable the sound chip
    lda #8                                                            ; 207f: a9 08       ..
    sta system_via_register_b                                         ; 2081: 8d 40 fe    .@.
    pla                                                               ; 2084: 68          h
    rts                                                               ; 2085: 60          `

test_key_x:
    ; On Entry:
    ;     X: $61 or $62
    ; Test whether the key whose internal key number is in X is pressed (reading the
    ; keyboard directly: bit 7 of the System VIA's port A is set if it is)
    sei                                                               ; 2086: 78          x
    ; Disable keyboard auto-scanning
    lda #3                                                            ; 2087: a9 03       ..
    sta system_via_register_b                                         ; 2089: 8d 40 fe    .@.
    ; Make bits 0 to 6 of System VIA port A outputs, and bit 7 an input
    lda #$7f                                                          ; 208c: a9 7f       ..
    sta system_via_ddra                                               ; 208e: 8d 43 fe    .C.
    stx system_via_register_a_no_handshake                            ; 2091: 8e 4f fe    .O.
    ldx system_via_register_a_no_handshake                            ; 2094: ae 4f fe    .O.
    ; Enable keyboard auto-scanning
    lda #$0b                                                          ; 2097: a9 0b       ..
    sta system_via_register_b                                         ; 2099: 8d 40 fe    .@.
    txa                                                               ; 209c: 8a          .
    cli                                                               ; 209d: 58          X
    rts                                                               ; 209e: 60          `

sub_c209f:
    ; On Entry:
    ;     N: clear
    ;     A is an input
    bmi return_1                                                      ; 209f: 30 0d       0.
    sta system_via_register_a_no_handshake                            ; 20a1: 8d 4f fe    .O.
    ; Enable the sound chip
    lda #0                                                            ; 20a4: a9 00       ..
    sta system_via_register_b                                         ; 20a6: 8d 40 fe    .@.
    ; Disable the sound chip
    lda #8                                                            ; 20a9: a9 08       ..
    sta system_via_register_b                                         ; 20ab: 8d 40 fe    .@.
return_1:
    rts                                                               ; 20ae: 60          `

pydis_end:


; Automatically generated labels:
;     return_1
;     sub_c209f

; Stats:
;
;     Total size (Code + Data) = 175 bytes
;     Code                     = 175 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 78
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

