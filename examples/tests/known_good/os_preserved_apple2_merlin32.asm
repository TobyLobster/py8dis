; Assemble with Merlin 32, which writes the program to the file DSK names
; (os_preserved_apple2_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . os_preserved_apple2_merlin32.asm

    typ $06
    dsk os_preserved_apple2_merlin32

; Memory locations

; Zero page ($00-$ff)
l0006   equ $06
l0007   equ $07

; Monitor ROM ($f800-$ffff)
PLOT    equ $f800
WAIT    equ $fca8
COUT    equ $fded
COUT1   equ $fdf0
SETINV  equ $fe80

    org $2000

pydis_start
start
    ; Call COUT1 5 times, with A from the 5 bytes at l203a
    ldx #0                                                            ; 2000: a2 00       ".  A:-- X:00 Y:-- n---Z-
; $2002 referenced 1 time by $200b
loop_c2002
    lda l203a,x                                                       ; 2002: bd 3a 20    =.. A:-- X:0- Y:-- ------ ; A=character
    jsr COUT1                                                         ; 2005: 20 f0 fd    .p} A:-- X:0- Y:-- ------ ; Print a character on the screen
    inx                                                               ; 2008: e8          h   A:-- X:0- Y:-- n---z-
    cpx #5                                                            ; 2009: e0 05       `.  A:-- X:0- Y:-- ----??
    bne loop_c2002                                                    ; 200b: d0 f5       Pu  A:-- X:05 Y:-- n---ZC
    stx l0006                                                         ; 200d: 86 06       ..  A:-- X:05 Y:-- n---ZC [06]:05 ; X=5
    ldx #3                                                            ; 200f: a2 03       ".  A:-- X:03 Y:-- n---zC [06]:05
    ldy #4                                                            ; 2011: a0 04        .  A:-- X:03 Y:04 n---zC [06]:05
    lda #$10                                                          ; 2013: a9 10       ).  A:10 X:03 Y:04 n---zC [06]:05
    jsr WAIT                                                          ; 2015: 20 a8 fc    .(| A:-- X:03 Y:04 ------ ; Wait 869 cycles (about 0.8 ms)
    stx l0007                                                         ; 2018: 86 07       ..  A:-- X:03 Y:04 ------ [07]:03
    lda #1                                                            ; 201a: a9 01       ).  A:01 X:03 Y:04 n---z- [07]:03
    ldx #2                                                            ; 201c: a2 02       ".  A:01 X:02 Y:04 n---z- [07]:03
    ldy #9                                                            ; 201e: a0 09        .  A:01 X:02 Y:09 n---z- [07]:03
    jsr SETINV                                                        ; 2020: 20 80 fe    ..~ A:01 X:02 Y:-- ------ ; Print in inverse
    sta l0006                                                         ; 2023: 85 06       ..  A:01 X:02 Y:-- ------ [06]:01
    ldx #6                                                            ; 2025: a2 06       ".  A:01 X:06 Y:-- n---z- [06]:01
    ldy #$0a                                                          ; 2027: a0 0a        .  A:01 X:06 Y:0a n---z- [06]:01 ; Y=column (0-39)
    lda #5                                                            ; 2029: a9 05       ).  A:05 X:06 Y:0a n---z- [06]:01 ; A=row (0-47)
    jsr PLOT                                                          ; 202b: 20 00 f8    ..x A:-- X:06 Y:0a ------ ; Plot a lo-res block (in COLOR)
    stx l0007                                                         ; 202e: 86 07       ..  A:-- X:06 Y:0a ------ [07]:06
    ldx #2                                                            ; 2030: a2 02       ".  A:-- X:02 Y:0a n---z- [07]:06
    lda #"A"                                                          ; 2032: a9 c1       )A  A:c1 X:02 Y:0a N---z- [07]:06
    jsr COUT                                                          ; 2034: 20 ed fd    .m} A:-- X:-- Y:-- ------ ; Print 'A'
    stx l0006                                                         ; 2037: 86 06       ..  A:-- X:-- Y:-- ------
    rts                                                               ; 2039: 60          .   A:-- X:-- Y:-- ------

; A table of 5 bytes, indexed by X (0 to 4), read at $2002
; $203a referenced 1 time by $2002
l203a
    dfb $48, $45, $4c, $4c, $4f                                       ; 203a: 48 45 4c... ...
pydis_end


; Label references by decreasing frequency:
;     l0006:        3
;     l0007:        2
;     COUT:         1
;     COUT1:        1
;     PLOT:         1
;     SETINV:       1
;     WAIT:         1
;     l203a:        1
;     loop_c2002:   1

; Automatically generated labels:
;     l0006
;     l0007
;     l203a
;     loop_c2002

; Stats:
;
;     Total size (Code + Data) = 63 bytes
;     Code                     = 58 bytes (92%)
;     Data                     = 5 bytes (8%)
;
;     Number of instructions   = 27
;     Number of data bytes     = 5 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0
