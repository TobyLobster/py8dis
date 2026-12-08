; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
test_byte   = $0070

; MOS entry points ($ffb3-$fff9)
OSWRCH  = $ffee

    .org $2000

; ***************************************************************************************
pydis_start:
start:
    jsr print_message                                                 ; 2000: 20 10 20     .  ; Print welcome message
    stx test_byte                                                     ; 2003: 86 70       .p  ; X=Length of the message just printed
    lda #$aa                                                          ; 2005: a9 aa       ..  ; A=number to print
    ; Print "170"
    jsr print_decimal_number                                          ; 2007: 20 29 20     )
    lda test_byte                                                     ; 200a: a5 70       .p  ; A=number to print
    jsr print_hex_number                                              ; 200c: 20 45 20     E  ; Print a byte as hexadecimal
    rts                                                               ; 200f: 60          `

; ***************************************************************************************
; Print welcome message
; 
; Displays the welcome message at the start of the code. Only used once.
; ***************************************************************************************
print_message:
    ; On Exit:
    ;     X: Length of the message just printed
    ;     Y is preserved
    ldx #0                                                            ; 2010: a2 00       ..
    ; Print "Welcome!\n\r"
print_loop:
    lda welcome_message,x                                             ; 2012: bd 1e 20    ..
    jsr OSWRCH                                                        ; 2015: 20 ee ff     .. ; Write character A
    inx                                                               ; 2018: e8          .
    cmp #0                                                            ; 2019: c9 00       ..
    bne print_loop                                                    ; 201b: d0 f5       ..
    rts                                                               ; 201d: 60          `

welcome_message:
    .byte "Welcome!"                                                  ; 201e: 57 65 6c... Wel
    .byte $0a, $0d, 0                                                 ; 2026: 0a 0d 00    ...

; ***************************************************************************************
; Print a byte as a decimal number 000-255
; ***************************************************************************************
print_decimal_number:
    ; On Entry:
    ;     A: number to print
    ; Print A as 3 decimal digits
    ldy #2                                                            ; 2029: a0 02       ..
loop_next_decimal_digit:
    ldx #'0'                                                          ; 202b: a2 30       .0
loop_finding_digit:
    cmp decimal_digits,y                                              ; 202d: d9 42 20    .B
    bcc found_digit                                                   ; 2030: 90 06       ..
    sbc decimal_digits,y                                              ; 2032: f9 42 20    .B
    inx                                                               ; 2035: e8          .
    bne loop_finding_digit                                            ; 2036: d0 f5       ..  ; ALWAYS branch
found_digit:
    pha                                                               ; 2038: 48          H
    txa                                                               ; 2039: 8a          .
    jsr OSWRCH                                                        ; 203a: 20 ee ff     .. ; Write character A
    pla                                                               ; 203d: 68          h
    dey                                                               ; 203e: 88          .
    bpl loop_next_decimal_digit                                       ; 203f: 10 ea       ..
    rts                                                               ; 2041: 60          `

; A table of 3 bytes, indexed by Y (0 to 2), read at $202d and $2032
decimal_digits:
    .byte 1, 10, 100                                                  ; 2042: 01 0a 64    ..d

; ***************************************************************************************
; Print a byte as hexadecimal
; 
; Prints a two digit hex number 00-FF.
; ***************************************************************************************
print_hex_number:
    ; On Entry:
    ;     A: number to print
    ; On Exit:
    ;     A: (corrupted)
    ;     X and Y are preserved
    ; Print A as 2 hex digits
    pha                                                               ; 2045: 48          H
    lsr                                                               ; 2046: 4a          J
    lsr                                                               ; 2047: 4a          J
    lsr                                                               ; 2048: 4a          J
    lsr                                                               ; 2049: 4a          J
    jsr print_hex_digit                                               ; 204a: 20 50 20     P
    pla                                                               ; 204d: 68          h
    and #$0f                                                          ; 204e: 29 0f       ).
print_hex_digit:
    ; On Entry:
    ;     A: 0 to $0f
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F'), using decimal mode
    ; Print A as a hex digit (up to $0f)
    sed                                                               ; 2050: f8          .
    cmp #$0a                                                          ; 2051: c9 0a       ..
    adc #'0'                                                          ; 2053: 69 30       i0
    cld                                                               ; 2055: d8          .
    jmp OSWRCH                                                        ; 2056: 4c ee ff    L.. ; Write character A

pydis_end:


; Stats:
;
;     Total size (Code + Data) = 89 bytes
;     Code                     = 75 bytes (84%)
;     Data                     = 14 bytes (16%)
;
;     Number of instructions   = 41
;     Number of data bytes     = 6 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 8 bytes
;     Number of strings        = 1

