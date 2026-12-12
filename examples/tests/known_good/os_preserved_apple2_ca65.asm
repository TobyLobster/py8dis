; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; The character map for high ASCII (for strings and character literals)
    .charmap $20, $a0 ; ' '
    .charmap $21, $a1 ; '!'
    .charmap $22, $a2 ; '"'
    .charmap $23, $a3 ; '#'
    .charmap $24, $a4 ; '$'
    .charmap $25, $a5 ; '%'
    .charmap $26, $a6 ; '&'
    .charmap $27, $a7 ; '''
    .charmap $28, $a8 ; '('
    .charmap $29, $a9 ; ')'
    .charmap $2a, $aa ; '*'
    .charmap $2b, $ab ; '+'
    .charmap $2c, $ac ; ','
    .charmap $2d, $ad ; '-'
    .charmap $2e, $ae ; '.'
    .charmap $2f, $af ; '/'
    .charmap $30, $b0 ; '0'
    .charmap $31, $b1 ; '1'
    .charmap $32, $b2 ; '2'
    .charmap $33, $b3 ; '3'
    .charmap $34, $b4 ; '4'
    .charmap $35, $b5 ; '5'
    .charmap $36, $b6 ; '6'
    .charmap $37, $b7 ; '7'
    .charmap $38, $b8 ; '8'
    .charmap $39, $b9 ; '9'
    .charmap $3a, $ba ; ':'
    .charmap $3b, $bb ; ';'
    .charmap $3c, $bc ; '<'
    .charmap $3d, $bd ; '='
    .charmap $3e, $be ; '>'
    .charmap $3f, $bf ; '?'
    .charmap $40, $c0 ; '@'
    .charmap $41, $c1 ; 'A'
    .charmap $42, $c2 ; 'B'
    .charmap $43, $c3 ; 'C'
    .charmap $44, $c4 ; 'D'
    .charmap $45, $c5 ; 'E'
    .charmap $46, $c6 ; 'F'
    .charmap $47, $c7 ; 'G'
    .charmap $48, $c8 ; 'H'
    .charmap $49, $c9 ; 'I'
    .charmap $4a, $ca ; 'J'
    .charmap $4b, $cb ; 'K'
    .charmap $4c, $cc ; 'L'
    .charmap $4d, $cd ; 'M'
    .charmap $4e, $ce ; 'N'
    .charmap $4f, $cf ; 'O'
    .charmap $50, $d0 ; 'P'
    .charmap $51, $d1 ; 'Q'
    .charmap $52, $d2 ; 'R'
    .charmap $53, $d3 ; 'S'
    .charmap $54, $d4 ; 'T'
    .charmap $55, $d5 ; 'U'
    .charmap $56, $d6 ; 'V'
    .charmap $57, $d7 ; 'W'
    .charmap $58, $d8 ; 'X'
    .charmap $59, $d9 ; 'Y'
    .charmap $5a, $da ; 'Z'
    .charmap $5b, $db ; '['
    .charmap $5c, $dc ; '\'
    .charmap $5d, $dd ; ']'
    .charmap $5e, $de ; '^'
    .charmap $5f, $df ; '_'
    .charmap $60, $e0 ; '`'
    .charmap $61, $e1 ; 'a'
    .charmap $62, $e2 ; 'b'
    .charmap $63, $e3 ; 'c'
    .charmap $64, $e4 ; 'd'
    .charmap $65, $e5 ; 'e'
    .charmap $66, $e6 ; 'f'
    .charmap $67, $e7 ; 'g'
    .charmap $68, $e8 ; 'h'
    .charmap $69, $e9 ; 'i'
    .charmap $6a, $ea ; 'j'
    .charmap $6b, $eb ; 'k'
    .charmap $6c, $ec ; 'l'
    .charmap $6d, $ed ; 'm'
    .charmap $6e, $ee ; 'n'
    .charmap $6f, $ef ; 'o'
    .charmap $70, $f0 ; 'p'
    .charmap $71, $f1 ; 'q'
    .charmap $72, $f2 ; 'r'
    .charmap $73, $f3 ; 's'
    .charmap $74, $f4 ; 't'
    .charmap $75, $f5 ; 'u'
    .charmap $76, $f6 ; 'v'
    .charmap $77, $f7 ; 'w'
    .charmap $78, $f8 ; 'x'
    .charmap $79, $f9 ; 'y'
    .charmap $7a, $fa ; 'z'
    .charmap $7b, $fb ; '{'
    .charmap $7c, $fc ; '|'
    .charmap $7d, $fd ; '}'
    .charmap $7e, $fe ; '~'

; Memory locations

; Zero page ($0000-$00ff)
l0006   = $0006
l0007   = $0007

; Monitor ROM ($f800-$ffff)
PLOT    = $f800
WAIT    = $fca8
COUT    = $fded
COUT1   = $fdf0
SETINV  = $fe80

    .org $2000

pydis_start:
start:
    ; Call COUT1 5 times, with A from the 5 bytes at l203a
    ldx #0                                                            ; 2000: a2 00       ".  A:-- X:00 Y:-- n---Z-
; $2002 referenced 1 time by $200b
loop_c2002:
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
    lda #'A'                                                          ; 2032: a9 c1       )A  A:c1 X:02 Y:0a N---z- [07]:06
    jsr COUT                                                          ; 2034: 20 ed fd    .m} A:-- X:-- Y:-- ------ ; Print 'A'
    stx l0006                                                         ; 2037: 86 06       ..  A:-- X:-- Y:-- ------
    rts                                                               ; 2039: 60          .   A:-- X:-- Y:-- ------

; A table of 5 bytes, indexed by X (0 to 4), read at $2002
; $203a referenced 1 time by $2002
l203a:
    .byte $48, $45, $4c, $4c, $4f                                     ; 203a: 48 45 4c... ...
pydis_end:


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

