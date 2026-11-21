; Assemble with Merlin 32, which writes the program to the file DSK names
; (moving2_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . moving2_merlin32.asm

    typ $06
    dsk moving2_merlin32

    org $3000

pydis_start
    dfb 0                                                             ; 3000: 00          .

; Move 1: $3001 to $3002 for length 256
    org $3002
    dfb   1,   2,   3,   4,   5,   6,   7,   8,   9, $0a, $0b, $0c    ; 3001: 01 02 03... ... :3002[1]
    dfb $0d, $0e, $0f, $10, $11, $12, $13, $14, $15, $16, $17, $18    ; 300d: 0d 0e 0f... ... :300e[1]
    dfb $19, $1a, $1b, $1c, $1d, $1e, $1f                             ; 3019: 19 1a 1b... ... :301a[1]
    asc ' !"#$%&', $27, '()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQR' ; 3020: 20 21 22...  !" :3021[1]
    asc 'STUVWXYZ[\]^_`abcdefghijklmnopqrstuvwxyz{|}~'                ; 3053: 53 54 55... STU :3054[1]
    dfb $7f, $80, $81, $82, $83, $84, $85, $86, $87, $88, $89, $8a    ; 307f: 7f 80 81... ... :3080[1]
    dfb $8b, $8c, $8d, $8e, $8f, $90, $91, $92, $93, $94, $95, $96    ; 308b: 8b 8c 8d... ... :308c[1]
    dfb $97, $98, $99, $9a, $9b, $9c, $9d, $9e, $9f, $a0, $a1, $a2    ; 3097: 97 98 99... ... :3098[1]
    dfb $a3, $a4, $a5, $a6, $a7, $a8, $a9, $aa, $ab, $ac, $ad, $ae    ; 30a3: a3 a4 a5... ... :30a4[1]
    dfb $af, $b0, $b1, $b2, $b3, $b4, $b5, $b6, $b7, $b8, $b9, $ba    ; 30af: af b0 b1... ... :30b0[1]
    dfb $bb, $bc, $bd, $be, $bf, $c0, $c1, $c2, $c3, $c4, $c5, $c6    ; 30bb: bb bc bd... ... :30bc[1]
    dfb $c7, $c8, $c9, $ca, $cb, $cc, $cd, $ce, $cf, $d0, $d1, $d2    ; 30c7: c7 c8 c9... ... :30c8[1]
    dfb $d3, $d4, $d5, $d6, $d7, $d8, $d9, $da, $db, $dc, $dd, $de    ; 30d3: d3 d4 d5... ... :30d4[1]
    dfb $df, $e0, $e1, $e2, $e3, $e4, $e5, $e6, $e7, $e8, $e9, $ea    ; 30df: df e0 e1... ... :30e0[1]
    dfb $eb, $ec, $ed, $ee, $ef, $f0, $f1, $f2, $f3, $f4, $f5, $f6    ; 30eb: eb ec ed... ... :30ec[1]
    dfb $f7, $f8, $f9, $fa, $fb, $fc, $fd, $fe, $ff                   ; 30f7: f7 f8 f9... ... :30f8[1]
    dfb 0                                                             ; 3100: 00          .   :3101[1]
    org $3101

pydis_end


; Stats:
;
;     Total size (Code + Data) = 257 bytes
;     Code                     = 0 bytes (0%)
;     Data                     = 257 bytes (100%)
;
;     Number of instructions   = 0
;     Number of data bytes     = 162 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 95 bytes
;     Number of strings        = 1
