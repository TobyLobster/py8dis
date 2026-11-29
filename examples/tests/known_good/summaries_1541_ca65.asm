; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
job_track_sector = $0006

    .org $0500

pydis_start:
start:
    ldx #3                                                            ; 0500: a2 03       ..  A:-- X:03 Y:-- n---z-
    jsr sub_c0508                                                     ; 0502: 20 08 05     .. A:01 X:03 Y:-- n---z- [11]:01
    stx job_track_sector+10                                           ; 0505: 86 10       ..  A:01 X:03 Y:-- n---z- [10]:03 [11]:01
    rts                                                               ; 0507: 60          .   A:-- X:-- Y:-- ------

; $0508 referenced 1 time by $0502
sub_c0508:
    ; On Exit:
    ;     X is preserved
    ; 
    ; Used after the calls (call -> use):
    ;     X: $0502 -> $0505 stx
    lda #1                                                            ; 0508: a9 01       ..  A:01 X:03 Y:-- n---z-
    brk                                                               ; 050a: 00          .   A:-- X:-- Y:-- ------

    .byte $ea                                                         ; 050b: ea          .

    sta job_track_sector+11                                           ; 050c: 85 11       ..  A:01 X:03 Y:-- n---z- [11]:01 ; A=1
    rts                                                               ; 050e: 60          .   A:-- X:-- Y:-- ------

pydis_end:


; Label references by decreasing frequency:
;     sub_c0508:   1

; Automatically generated labels:
;     sub_c0508

; Stats:
;
;     Total size (Code + Data) = 15 bytes
;     Code                     = 14 bytes (93%)
;     Data                     = 1 bytes (7%)
;
;     Number of instructions   = 8
;     Number of data bytes     = 1 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

