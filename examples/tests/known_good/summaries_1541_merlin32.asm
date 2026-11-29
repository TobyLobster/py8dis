; Assemble with Merlin 32, which writes the program to the file DSK names
; (summaries_1541_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . summaries_1541_merlin32.asm

    typ $06
    dsk summaries_1541_merlin32

; Memory locations

; Zero page ($00-$ff)
job_track_sector equ $06

    org $0500

pydis_start
start
    ldx #3                                                            ; 0500: a2 03       ..  A:-- X:03 Y:-- n---z-
    jsr sub_c0508                                                     ; 0502: 20 08 05     .. A:01 X:03 Y:-- n---z- [11]:01
    stx job_track_sector+10                                           ; 0505: 86 10       ..  A:01 X:03 Y:-- n---z- [10]:03 [11]:01
    rts                                                               ; 0507: 60          .   A:-- X:-- Y:-- ------

; $0508 referenced 1 time by $0502
sub_c0508
    ; On Exit:
    ;     X is preserved
    ; 
    ; Used after the calls (call -> use):
    ;     X: $0502 -> $0505 stx
    lda #1                                                            ; 0508: a9 01       ..  A:01 X:03 Y:-- n---z-
    brk                                                               ; 050a: 00          .   A:-- X:-- Y:-- ------

    dfb $ea                                                           ; 050b: ea          .

    sta job_track_sector+11                                           ; 050c: 85 11       ..  A:01 X:03 Y:-- n---z- [11]:01 ; A=1
    rts                                                               ; 050e: 60          .   A:-- X:-- Y:-- ------

pydis_end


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
