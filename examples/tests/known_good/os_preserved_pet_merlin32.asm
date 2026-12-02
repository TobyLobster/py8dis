; Assemble with Merlin 32, which writes the program to the file DSK names
; (os_preserved_pet_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . os_preserved_pet_merlin32.asm

    typ $06
    dsk os_preserved_pet_merlin32

; Memory locations

; Zero page ($00-$ff)
basic_rnd_seed  equ $88
jiffy_clock     equ $8d
io_start_ptr    equ $fb
STAH            equ $fc

; Kernal entry points ($ffc0-$fff9)
CLRCHN  equ $ffcc
CHROUT  equ $ffd2

    org $2000

pydis_start
start
    ldy #0                                                            ; 2000: a0 00       ..  A:-- X:-- Y:00 n---Z-
    ; Print "hello"
; $2002 referenced 1 time by $200b
loop_c2002
    lda l2024,y                                                       ; 2002: b9 24 20    .$  A:-- X:-- Y:0- ------ ; A=character to output
    jsr CHROUT                                                        ; 2005: 20 d2 ff     R. A:-- X:-- Y:0- ------ ; Output a character
    iny                                                               ; 2008: c8          H   A:-- X:-- Y:0- n---z-
    cpy #5                                                            ; 2009: c0 05       ..  A:-- X:-- Y:0- ----??
    bne loop_c2002                                                    ; 200b: d0 f5       P.  A:-- X:-- Y:05 n---ZC
    sty io_start_ptr                                                  ; 200d: 84 fb       ..  A:-- X:-- Y:05 n---ZC [fb]:05 ; Y=5
    ldy #7                                                            ; 200f: a0 07       ..  A:-- X:-- Y:07 n---zC [fb]:05
    jsr CLRCHN                                                        ; 2011: 20 cc ff     L. A:-- X:-- Y:07 ------ ; Restore the default input and output (keyboard and screen)
    sty STAH                                                          ; 2014: 84 fc       ..  A:-- X:-- Y:07 ------ [fc]:07
    lda #1                                                            ; 2016: a9 01       ..  A:01 X:-- Y:07 n---z- [fc]:07 ; A=character to output
    sta basic_rnd_seed+4                                              ; 2018: 85 8c       ..  A:01 X:-- Y:07 n---z- [8c]:01 [fc]:07
    sta jiffy_clock                                                   ; 201a: 85 8d       ..  A:01 X:-- Y:07 n---z- [8c]:01 [8d]:01 [fc]:07
    jsr CHROUT                                                        ; 201c: 20 d2 ff     R. A:-- X:-- Y:07 ------ [8c]:01 ; Output $01
    lda basic_rnd_seed+4                                              ; 201f: a5 8c       ..  A:01 X:-- Y:07 n---z- [8c]:01 ; Redundant instruction?
    lda jiffy_clock                                                   ; 2021: a5 8d       ..  A:-- X:-- Y:07 ------ [8c]:01
    rts                                                               ; 2023: 60          .   A:-- X:-- Y:-- ------

; A table of 5 bytes, indexed by Y (0 to 4), read at $2002
; $2024 referenced 1 time by $2002
l2024
    dfb $48, $45, $4c, $4c, $4f ; petscii "hello"                     ; 2024: 48 45 4c... hel
pydis_end


; Label references by decreasing frequency:
;     CHROUT:         2
;     jiffy_clock:    2
;     CLRCHN:         1
;     STAH:           1
;     io_start_ptr:   1
;     l2024:          1
;     loop_c2002:     1

; Automatically generated labels:
;     l2024
;     loop_c2002

; Stats:
;
;     Total size (Code + Data) = 41 bytes
;     Code                     = 36 bytes (88%)
;     Data                     = 5 bytes (12%)
;
;     Number of instructions   = 17
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 5 bytes
;     Number of strings        = 1
