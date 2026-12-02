; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; OS entry points ($ffcb-$fff9)
OSWRCH  = $fff4

; The ATM file's header
    .org $28ea
    .byte $41, $54, $4d, $20, $54, $45, $53, $54, 0, 0, 0, 0, 0, 0, 0, 0 ; Name: "ATM TEST"
    .word $2900 ; Load address
    .word $2906 ; Execution address
    .word $0014 ; Length

    .org $2900

; A table of 6 bytes, indexed by X (0 to 5), read at $2908
; $2900 referenced 1 time by $2908
pydis_start:
    .byte "HELLO"                                                     ; 2900: 48 45 4c... HEL
    .byte $0d                                                         ; 2905: 0d          .

; The ATM file's execution address
    ldx #0                                                            ; 2906: a2 00       ..
    ; Print "HELLO"
    ; Move the cursor to the start of the line
; $2908 referenced 1 time by $2911
loop_c2908:
    lda pydis_start,x                                                 ; 2908: bd 00 29    ..)
    jsr OSWRCH                                                        ; 290b: 20 f4 ff     .. ; Write character
    inx                                                               ; 290e: e8          .
    cpx #6                                                            ; 290f: e0 06       ..
    bne loop_c2908                                                    ; 2911: d0 f5       ..
    rts                                                               ; 2913: 60          `

pydis_end:


; Label references by decreasing frequency:
;     OSWRCH:        1
;     loop_c2908:    1
;     pydis_start:   1

; Automatically generated labels:
;     loop_c2908

; Stats:
;
;     Total size (Code + Data) = 20 bytes
;     Code                     = 14 bytes (70%)
;     Data                     = 6 bytes (30%)
;
;     Number of instructions   = 7
;     Number of data bytes     = 1 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 5 bytes
;     Number of strings        = 1

