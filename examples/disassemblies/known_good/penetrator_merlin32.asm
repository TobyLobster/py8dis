; Assemble with Merlin 32, which writes the program to the file DSK names
; (penetrator_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . penetrator_merlin32.asm

    typ $06
    dsk penetrator_merlin32

; Constants
MLI_CLOSE   equ $cc
MLI_CREATE  equ $c0
MLI_OPEN    equ $c8
MLI_QUIT    equ $65
MLI_READ    equ $ca
MLI_WRITE   equ $cb

; Memory locations

; Zero page ($00-$ff)
zWorldPtr       equ $50
zVramH          equ $52
zScreenCol      equ $53
zEnemyCol       equ $54
zCollision      equ $55
tempBlock       equ $56
Bit1Mask        equ $6c
Bit2Mask        equ $6d
Bit3Mask        equ $6e
Bit4Mask        equ $6f
Bit5Mask        equ $70
Bit6Mask        equ $71
Bit7Mask        equ $72
Bit8Mask        equ $73
Bit12Mask       equ $74
Bit34Mask       equ $75
Bit76Mask       equ $76
Bit8432Mask     equ $77
Bit8765Mask     equ $78
numPlayers      equ $79
activePlayer    equ $7a
gameMode        equ $7b
playerShipX     equ $7c
playerShipY     equ $7d
terrainOrigin   equ $7e
stopScrolling   equ $7f
playerDead      equ $80
monsterCnt      equ $81
inFlight        equ $82
VARPNT          equ $83
victory         equ $84
nextStage       equ $85
bufferInsert    equ $86
bufferDraw      equ $87
bulletIndex     equ $88
dangerTickCount equ $89
dangerTickIdx   equ $8a
moveHorz        equ $8b
moveVert        equ $8c
updateHUD       equ $8d
flipFlop        equ $8e
backLayer       equ $8f
enemyHit        equ $90
enemyHitType    equ $91
lastInput       equ $92
pause           equ $93
fireCoolDown    equ $94
pathPos         equ $95
audioMask       equ $96
audioFrame      equ $97
audioExplFrame  equ $98

; Input buffer ($0200-$02ff)
pathname equ $0280

; Vectors ($03f0-$03ff)
PWREDUP equ $03f4

; Other
io_buffer   equ $1c00

; Hi-res page 1 ($2000-$3fff)
l2000   equ $2000
l202c   equ $202c
l2054   equ $2054
l2084   equ $2084
l20ac   equ $20ac
l20d4   equ $20d4
l2100   equ $2100
l2104   equ $2104
l212c   equ $212c
l2154   equ $2154
l2184   equ $2184
l21ac   equ $21ac
l21d4   equ $21d4
l2200   equ $2200
l2204   equ $2204
l222c   equ $222c
l2254   equ $2254
l2284   equ $2284
l22ac   equ $22ac
l22d4   equ $22d4
l2300   equ $2300
l2304   equ $2304
l232c   equ $232c
l2354   equ $2354
l2384   equ $2384
l23ac   equ $23ac
l2400   equ $2400
l242c   equ $242c
l2454   equ $2454
l2484   equ $2484
l24ac   equ $24ac
l24d4   equ $24d4
l2500   equ $2500
l2504   equ $2504
l252c   equ $252c
l2554   equ $2554
l2584   equ $2584
l25ac   equ $25ac
l25d4   equ $25d4
l2600   equ $2600
l2604   equ $2604
l262c   equ $262c
l2654   equ $2654
l2684   equ $2684
l26ac   equ $26ac
l26d4   equ $26d4
l2700   equ $2700
l2704   equ $2704
l272c   equ $272c
l2754   equ $2754
l2784   equ $2784
l27ac   equ $27ac
l2800   equ $2800
l282c   equ $282c
l2854   equ $2854
l2884   equ $2884
l28ac   equ $28ac
l28d4   equ $28d4
l2900   equ $2900
l2904   equ $2904
l292c   equ $292c
l2954   equ $2954
l2984   equ $2984
l29ac   equ $29ac
l29d4   equ $29d4
l2a00   equ $2a00
l2a04   equ $2a04
l2a2c   equ $2a2c
l2a54   equ $2a54
l2a84   equ $2a84
l2aac   equ $2aac
l2ad4   equ $2ad4
l2b00   equ $2b00
l2b04   equ $2b04
l2b2c   equ $2b2c
l2b54   equ $2b54
l2b84   equ $2b84
l2bac   equ $2bac
l2c00   equ $2c00
l2c2c   equ $2c2c
l2c54   equ $2c54
l2c84   equ $2c84
l2cac   equ $2cac
l2cd4   equ $2cd4
l2d00   equ $2d00
l2d04   equ $2d04
l2d2c   equ $2d2c
l2d54   equ $2d54
l2d84   equ $2d84
l2dac   equ $2dac
l2dd4   equ $2dd4
l2e00   equ $2e00
l2e04   equ $2e04
l2e2c   equ $2e2c
l2e54   equ $2e54
l2e84   equ $2e84
l2eac   equ $2eac
l2ed4   equ $2ed4
l2f00   equ $2f00
l2f04   equ $2f04
l2f2c   equ $2f2c
l2f54   equ $2f54
l2f84   equ $2f84
l2fac   equ $2fac
l3000   equ $3000
l302c   equ $302c
l3054   equ $3054
l3084   equ $3084
l30ac   equ $30ac
l30d4   equ $30d4
l3100   equ $3100
l3104   equ $3104
l312c   equ $312c
l3154   equ $3154
l3184   equ $3184
l31ac   equ $31ac
l31d4   equ $31d4
l3200   equ $3200
l3204   equ $3204
l322c   equ $322c
l3254   equ $3254
l3284   equ $3284
l32ac   equ $32ac
l32d4   equ $32d4
l3300   equ $3300
l3304   equ $3304
l332c   equ $332c
l3354   equ $3354
l3384   equ $3384
l33ac   equ $33ac
l3400   equ $3400
l342c   equ $342c
l3454   equ $3454
l3484   equ $3484
l34ac   equ $34ac
l34d4   equ $34d4
l3500   equ $3500
l3504   equ $3504
l352c   equ $352c
l3554   equ $3554
l3584   equ $3584
l35ac   equ $35ac
l35d4   equ $35d4
l3600   equ $3600
l3604   equ $3604
l362c   equ $362c
l3654   equ $3654
l3684   equ $3684
l36ac   equ $36ac
l36d4   equ $36d4
l3700   equ $3700
l3704   equ $3704
l372c   equ $372c
l3754   equ $3754
l3784   equ $3784
l37ac   equ $37ac
l3800   equ $3800
l382c   equ $382c
l3854   equ $3854
l3884   equ $3884
l38ac   equ $38ac
l38d4   equ $38d4
l3900   equ $3900
l3904   equ $3904
l392c   equ $392c
l3954   equ $3954
l3984   equ $3984
l39ac   equ $39ac
l39d4   equ $39d4
l3a00   equ $3a00
l3a04   equ $3a04
l3a2c   equ $3a2c
l3a54   equ $3a54
l3a84   equ $3a84
l3aac   equ $3aac
l3ad4   equ $3ad4
l3b00   equ $3b00
l3b04   equ $3b04
l3b2c   equ $3b2c
l3b54   equ $3b54
l3b84   equ $3b84
l3bac   equ $3bac
l3c00   equ $3c00
l3c2c   equ $3c2c
l3c54   equ $3c54
l3c84   equ $3c84
l3cac   equ $3cac
l3cd4   equ $3cd4
l3d00   equ $3d00
l3d04   equ $3d04
l3d2c   equ $3d2c
l3d54   equ $3d54
l3d84   equ $3d84
l3dac   equ $3dac
l3dd4   equ $3dd4
l3e00   equ $3e00
l3e04   equ $3e04
l3e2c   equ $3e2c
l3e54   equ $3e54
l3e84   equ $3e84
l3eac   equ $3eac
l3ed4   equ $3ed4
l3f00   equ $3f00
l3f04   equ $3f04
l3f2c   equ $3f2c
l3f54   equ $3f54
l3f84   equ $3f84
l3fac   equ $3fac

; ProDOS global page ($bf00-$bfff)
MLI equ $bf00

; Soft switches ($c000-$c07f)
KBD     equ $c000
KBDSTRB equ $c010
SPKR    equ $c030
TXTPAGE1 equ $c054
TXTPAGE2 equ $c055
BUTN0   equ $c061
BUTN1   equ $c062
PADDL0  equ $c064
PADDL1  equ $c065
PTRIG   equ $c070

; 6502 vectors ($fffa-$ffff)
lffff   equ $ffff

; The AppleSingle file's header
    org $3fc6
    dfb 0, $05, $16, 0 ; AppleSingle's magic number
    dfb 0, $02, 0, 0 ; Version 2
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; Filler
    dfb 0, $02 ; 2 entries
    dfb 0, 0, 0, $01, 0, 0, 0, $3a, 0, 0, $79, $22 ; Entry 1: data fork, at offset 58, 31010 bytes
    dfb 0, 0, 0, $0b, 0, 0, 0, $32, 0, 0, 0, $08 ; Entry 2: ProDOS file info, at offset 50, 8 bytes
    dfb 0, $c3 ; Access: $c3
    dfb 0, $06 ; File type: $06 (BIN)
    dfb 0, 0, $40, 0 ; Aux type: $4000

    org $4000

; $4000 referenced 1 time by $7e3e
pydis_start
logo_picture
l402c equ logo_picture+44
l4054 equ logo_picture+84
l4084 equ logo_picture+132
l40ac equ logo_picture+172
l40d4 equ logo_picture+212
l4100 equ logo_picture+256
l4104 equ logo_picture+260
l412c equ logo_picture+300
l4154 equ logo_picture+340
l4184 equ logo_picture+388
l41ac equ logo_picture+428
l41d4 equ logo_picture+468
l4200 equ logo_picture+512
l4204 equ logo_picture+516
l422c equ logo_picture+556
l4254 equ logo_picture+596
l4284 equ logo_picture+644
l42ac equ logo_picture+684
l42d4 equ logo_picture+724
l4300 equ logo_picture+768
l4304 equ logo_picture+772
l432c equ logo_picture+812
l4354 equ logo_picture+852
l4384 equ logo_picture+900
l43ac equ logo_picture+940
l4400 equ logo_picture+1024
l442c equ logo_picture+1068
l4454 equ logo_picture+1108
l4484 equ logo_picture+1156
l44ac equ logo_picture+1196
l44d4 equ logo_picture+1236
l4500 equ logo_picture+1280
l4504 equ logo_picture+1284
l452c equ logo_picture+1324
l4554 equ logo_picture+1364
l4584 equ logo_picture+1412
l45ac equ logo_picture+1452
l45d4 equ logo_picture+1492
l4600 equ logo_picture+1536
l4604 equ logo_picture+1540
l462c equ logo_picture+1580
l4654 equ logo_picture+1620
l4684 equ logo_picture+1668
l46ac equ logo_picture+1708
l46d4 equ logo_picture+1748
l4700 equ logo_picture+1792
l4704 equ logo_picture+1796
l472c equ logo_picture+1836
l4754 equ logo_picture+1876
l4784 equ logo_picture+1924
l47ac equ logo_picture+1964
l4800 equ logo_picture+2048
l482c equ logo_picture+2092
l4854 equ logo_picture+2132
l4884 equ logo_picture+2180
l48ac equ logo_picture+2220
l48d4 equ logo_picture+2260
l4900 equ logo_picture+2304
l4904 equ logo_picture+2308
l492c equ logo_picture+2348
l4954 equ logo_picture+2388
l4984 equ logo_picture+2436
l49ac equ logo_picture+2476
l49d4 equ logo_picture+2516
l4a00 equ logo_picture+2560
l4a04 equ logo_picture+2564
l4a2c equ logo_picture+2604
l4a54 equ logo_picture+2644
l4a84 equ logo_picture+2692
l4aac equ logo_picture+2732
l4ad4 equ logo_picture+2772
l4b00 equ logo_picture+2816
l4b04 equ logo_picture+2820
l4b2c equ logo_picture+2860
l4b54 equ logo_picture+2900
l4b84 equ logo_picture+2948
l4bac equ logo_picture+2988
l4c00 equ logo_picture+3072
l4c2c equ logo_picture+3116
l4c54 equ logo_picture+3156
l4c84 equ logo_picture+3204
l4cac equ logo_picture+3244
l4cd4 equ logo_picture+3284
l4d00 equ logo_picture+3328
l4d04 equ logo_picture+3332
l4d2c equ logo_picture+3372
l4d54 equ logo_picture+3412
l4d84 equ logo_picture+3460
l4dac equ logo_picture+3500
l4dd4 equ logo_picture+3540
l4e00 equ logo_picture+3584
l4e04 equ logo_picture+3588
l4e2c equ logo_picture+3628
l4e54 equ logo_picture+3668
l4e84 equ logo_picture+3716
l4eac equ logo_picture+3756
l4ed4 equ logo_picture+3796
l4f00 equ logo_picture+3840
l4f04 equ logo_picture+3844
l4f2c equ logo_picture+3884
l4f54 equ logo_picture+3924
l4f84 equ logo_picture+3972
l4fac equ logo_picture+4012
l5000 equ logo_picture+4096
l502c equ logo_picture+4140
l5054 equ logo_picture+4180
l5084 equ logo_picture+4228
l50ac equ logo_picture+4268
l50d4 equ logo_picture+4308
l5100 equ logo_picture+4352
l5104 equ logo_picture+4356
l512c equ logo_picture+4396
l5154 equ logo_picture+4436
l5184 equ logo_picture+4484
l51ac equ logo_picture+4524
l51d4 equ logo_picture+4564
l5200 equ logo_picture+4608
l5204 equ logo_picture+4612
l522c equ logo_picture+4652
l5254 equ logo_picture+4692
l5284 equ logo_picture+4740
l52ac equ logo_picture+4780
l52d4 equ logo_picture+4820
l5300 equ logo_picture+4864
l5304 equ logo_picture+4868
l532c equ logo_picture+4908
l5354 equ logo_picture+4948
l5384 equ logo_picture+4996
l53ac equ logo_picture+5036
l5400 equ logo_picture+5120
l542c equ logo_picture+5164
l5454 equ logo_picture+5204
l5484 equ logo_picture+5252
l54ac equ logo_picture+5292
l54d4 equ logo_picture+5332
l5500 equ logo_picture+5376
l5504 equ logo_picture+5380
l552c equ logo_picture+5420
l5554 equ logo_picture+5460
l5584 equ logo_picture+5508
l55ac equ logo_picture+5548
l55d4 equ logo_picture+5588
l5600 equ logo_picture+5632
l5604 equ logo_picture+5636
l562c equ logo_picture+5676
l5654 equ logo_picture+5716
l5684 equ logo_picture+5764
l56ac equ logo_picture+5804
l56d4 equ logo_picture+5844
l5700 equ logo_picture+5888
l5704 equ logo_picture+5892
l572c equ logo_picture+5932
l5754 equ logo_picture+5972
l5784 equ logo_picture+6020
l57ac equ logo_picture+6060
l5800 equ logo_picture+6144
l582c equ logo_picture+6188
l5854 equ logo_picture+6228
l5884 equ logo_picture+6276
l58ac equ logo_picture+6316
l58d4 equ logo_picture+6356
l5900 equ logo_picture+6400
l5904 equ logo_picture+6404
l592c equ logo_picture+6444
l5954 equ logo_picture+6484
l5984 equ logo_picture+6532
l59ac equ logo_picture+6572
l59d4 equ logo_picture+6612
l5a00 equ logo_picture+6656
l5a04 equ logo_picture+6660
l5a2c equ logo_picture+6700
l5a54 equ logo_picture+6740
l5a84 equ logo_picture+6788
l5aac equ logo_picture+6828
l5ad4 equ logo_picture+6868
l5b00 equ logo_picture+6912
l5b04 equ logo_picture+6916
l5b2c equ logo_picture+6956
l5b54 equ logo_picture+6996
l5b84 equ logo_picture+7044
l5bac equ logo_picture+7084
l5c00 equ logo_picture+7168
l5c2c equ logo_picture+7212
l5c54 equ logo_picture+7252
l5c84 equ logo_picture+7300
l5cac equ logo_picture+7340
l5cd4 equ logo_picture+7380
l5d00 equ logo_picture+7424
l5d04 equ logo_picture+7428
l5d2c equ logo_picture+7468
l5d54 equ logo_picture+7508
l5d84 equ logo_picture+7556
l5dac equ logo_picture+7596
l5dd4 equ logo_picture+7636
l5e00 equ logo_picture+7680
l5e04 equ logo_picture+7684
l5e2c equ logo_picture+7724
l5e54 equ logo_picture+7764
l5e84 equ logo_picture+7812
l5eac equ logo_picture+7852
l5ed4 equ logo_picture+7892
l5f00 equ logo_picture+7936
l5f04 equ logo_picture+7940
l5f2c equ logo_picture+7980
l5f54 equ logo_picture+8020
l5f84 equ logo_picture+8068
l5fac equ logo_picture+8108
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4000: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 400c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4018: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   8,   0,   0    ; 4024: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $40    ; 4030: 00 00 00... ...
    dfb $7f, $0f,   0,   0,   8,   0,   0,   0, $5f,   0,   0,   0    ; 403c: 7f 0f 00... ...
    dfb   0,   0, $40,   0,   0,   0,   0,   0,   0,   0, $40, $1f    ; 4048: 00 00 40... ...
    dfb   0,   0,   0,   0,   0,   0, $7e, $73, $7d, $7f, $7f, $3f    ; 4054: 00 00 00... ...
    dfb $60, $7f,   1,   0, $60, $7f, $47, $79, $4f, $3b, $7f, $7f    ; 4060: 60 7f 01... ...
    dfb $79, $27, $78, $0f,   0,   0,   0,   0, $14,   0,   0,   0    ; 406c: 79 27 78... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4078: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4084: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4090: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 409c: 00 00 00... ...
    dfb   0,   0,   0,   0, $40,   0,   0,   0,   0,   0, $60, $0f    ; 40a8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $7e,   0    ; 40b4: 00 00 00... ...
    dfb $61,   0,   0,   2,   0,   2,   0,   0, $0e,   0, $54,   0    ; 40c0: 61 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   4,   0,   0,   0,   0    ; 40cc: 00 00 00... ...
    dfb $1c, $3c, $40, $6f, $7f, $7f, $47, $7f,   6, $7f, $7f, $0f    ; 40d8: 1c 3c 40... ...
    dfb $7f, $7f, $0f, $27, $7f, $11, $7c, $4f, $7f, $4f, $7b, $79    ; 40e4: 7f 7f 0f... ...
    dfb $0f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 40f0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 40fc: 00 00 00... ...
    dfb $7c,   7,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4108: 7c 07 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $0e    ; 4114: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4120: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $60,   7,   0,   0,   0    ; 412c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   8,   2,   0, $53, $2a    ; 4138: 00 00 00... ...
    dfb   0,   2,   0, $7e, $0d,   0, $40,   0,   0,   0,   0,   0    ; 4144: 00 02 00... ...
    dfb   0,   0,   0, $1c,   0,   0,   0,   0,   0, $70, $77,   5    ; 4150: 00 00 00... ...
    dfb $3c, $5f, $1f, $3f,   9, $7e, $7f, $3f, $7c, $7f, $1f, $1c    ; 415c: 3c 5f 1f... ...
    dfb $7f, $5f, $7c, $7f, $7f, $4f, $3f, $70, $0f,   0,   0,   0    ; 4168: 7f 5f 7c... ...
    dfb $7e,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4174: 7e 01 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $60, $1f, $78, $6f    ; 4180: 00 00 00... ...
    dfb $7f, $7f,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 418c: 7f 7f 01... ...
    dfb   0,   0, $70, $7d, $7c, $3f, $7f,   0,   0,   0,   0,   0    ; 4198: 00 00 70... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $51, $20,   6,   0,   0    ; 41a4: 00 00 00... ...
    dfb   0,   0,   0,   0, $63,   7,   0,   0,   0,   0,   0,   0    ; 41b0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $7e, $7f, $7f,   7,   0, $7c, $75    ; 41bc: 00 00 00... ...
    dfb $0f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   2    ; 41c8: 0f 00 00... ...
    dfb   0,   0,   0,   0, $7e, $7b, $0f, $40, $7f, $61, $5f, $4f    ; 41d4: 00 00 00... ...
    dfb $33,   0,   0, $78, $78, $7f, $7f, $78, $7c, $2b, $7f, $7f    ; 41e0: 33 00 00... ...
    dfb $7f, $4f, $41, $7f, $0f,   0,   0,   0, $7c,   1,   0,   0    ; 41ec: 7f 4f 41... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 41f8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $7c, $7f,   3, $7e, $0f, $7c, $73    ; 4204: 00 00 00... ...
    dfb $7f, $7f, $7f,   0,   0, $7f, $79, $0f, $78, $61, $47, $6f    ; 4210: 7f 7f 7f... ...
    dfb $67, $7f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 421c: 67 7f 00... ...
    dfb   0,   0,   0, $36,   0,   0,   0, $78,   3,   0,   0,   0    ; 4228: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4234: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $78, $78, $3f,   0,   0, $78,   0    ; 4240: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $20,   2,   0,   0, $78    ; 424c: 00 00 00... ...
    dfb $7e, $4f, $34, $3f, $78, $7f, $78, $3b, $6e, $61, $7f, $7f    ; 4258: 7e 4f 34... ...
    dfb $73, $7f, $7f, $61, $73, $7f, $7f, $7f, $7f, $39, $7f, $6f    ; 4264: 73 7f 7f... ...
    dfb $0f,   0,   0,   0, $22,   0,   0,   0,   0,   0,   0,   0    ; 4270: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40, $0a,   0,   0    ; 427c: 00 00 00... ...
    dfb   0, $40, $20,   0, $20,   4, $40, $18, $33, $44, $47,   8    ; 4288: 00 40 20... ...
    dfb $64, $21, $1e, $42,   8, $22, $48, $42, $12,   0,   0,   0    ; 4294: 64 21 1e... ...
    dfb   0,   0, $20,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 42a0: 00 00 20... ...
    dfb $40,   0,   0, $58, $7d,   3,   0,   0,   0,   0,   0,   0    ; 42ac: 40 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $78, $7f    ; 42b8: 00 00 00... ...
    dfb $77, $7c, $1f,   0,   0,   0,   0,   0, $10,   1,   0,   0    ; 42c4: 77 7c 1f... ...
    dfb   0,   0,   0, $14,   0,   0,   0, $78,   7, $6c, $0f, $1f    ; 42d0: 00 00 00... ...
    dfb $3f, $7c, $3f, $68, $3f, $43, $7f, $7f, $47, $7f,   0, $40    ; 42dc: 3f 7c 3f... ...
    dfb $7e, $79, $7f, $7f, $1f, $7f, $7f, $7f, $0f,   0,   0,   0    ; 42e8: 7e 79 7f... ...
    dfb $1e,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 42f4: 1e 00 00... ...
    dfb   0,   0,   0,   0, $40,   0,   0,   0,   0,   0,   4,   4    ; 4300: 00 00 00... ...
    dfb   0, $42,   7,   6,   9, $46, $61, $48, $44,   8,   8, $45    ; 430c: 00 42 07... ...
    dfb $10, $7c, $18,   4, $11,   0,   0,   0,   0,   0, $40,   0    ; 4318: 10 7c 18... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   4,   0, $78    ; 4324: 00 00 00... ...
    dfb $3f, $7d,   1,   0,   0,   0,   0,   0,   0,   0, $60, $7f    ; 4330: 3f 7d 01... ...
    dfb $1f,   0,   0, $7e, $7f, $1f, $7f, $7f, $7e, $77,   1,   7    ; 433c: 1f 00 00... ...
    dfb   0,   0,   0,   0, $20,   0,   0,   0,   0,   0,   0, $1c    ; 4348: 00 00 00... ...
    dfb   0,   0,   0, $78, $6f,   3, $7c, $7d, $3f, $3f, $1c, $68    ; 4354: 00 00 00... ...
    dfb $7f, $17, $40, $7f, $0f, $1c, $7c, $7f, $1b, $73, $7f, $7f    ; 4360: 7f 17 40... ...
    dfb $7f, $7c, $7f, $7f, $0f,   0,   0,   0,   0,   0,   0,   0    ; 436c: 7f 7c 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4378: 00 00 00... ...
    dfb $40, $0a,   0,   0,   0,   0, $40,   7,   0,   0,   0,   0    ; 4384: 40 0a 00... ...
    dfb   0,   0,   0, $40,   0,   0,   0,   0,   0,   0,   0,   0    ; 4390: 00 00 00... ...
    dfb $13,   0,   0,   0,   0,   0, $40,   0,   0,   0,   0,   0    ; 439c: 13 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $60, $7f, $79, $43    ; 43a8: 00 00 00... ...
    dfb $0f,   0,   0,   0,   0, $70, $7f, $61, $7d, $7f, $0b, $78    ; 43b4: 0f 00 00... ...
    dfb $1b, $78,   3,   0, $18,   0,   0,   0,   0,   0,   0,   0    ; 43c0: 1b 78 03... ...
    dfb $7e,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 43cc: 7e 01 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 43d8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 43e4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 43f0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 43fc: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4408: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4414: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4420: 00 00 00... ...
    dfb $40,   7,   0,   0,   0,   0, $0e,   0,   0,   0,   0,   0    ; 442c: 40 07 00... ...
    dfb   0,   0,   0, $40,   0, $1f,   0,   0,   8,   0,   0,   0    ; 4438: 00 00 00... ...
    dfb $5e,   0,   0,   0,   0,   0, $78,   3,   0,   0,   0,   0    ; 4444: 5e 00 00... ...
    dfb   0,   0,   0,   2,   0,   0,   0,   0,   0, $70, $7d, $6b    ; 4450: 00 00 00... ...
    dfb $73, $7f,   1, $40, $77, $0f,   0,   0, $7c, $7f, $47, $79    ; 445c: 73 7f 01... ...
    dfb $4f, $3b, $7f, $7f, $78, $4f, $44, $7f,   1,   0,   0,   0    ; 4468: 4f 3b 7f... ...
    dfb $22,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4474: 22 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4480: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 448c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4498: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 44a4: 00 00 00... ...
    dfb   0,   0, $60, $1f,   0,   0,   0,   0,   0,   0,   0,   0    ; 44b0: 00 00 60... ...
    dfb   0, $40, $79, $7f, $7f,   0, $40, $0a,   0,   2,   0,   0    ; 44bc: 00 40 79... ...
    dfb $0f,   0, $54,   0,   0,   0,   0,   0,   0,   0, $40, $3f    ; 44c8: 0f 00 54... ...
    dfb   0,   0,   0,   0, $0e, $1e, $60, $77, $7f, $7f, $78, $1f    ; 44d4: 00 00 00... ...
    dfb   4, $7f, $7f, $1f, $7f, $7f, $0f, $47, $7f, $73, $7e, $61    ; 44e0: 04 7f 7f... ...
    dfb $7f, $4f, $7b, $63, $0f,   0,   0,   0,   0,   0,   0,   0    ; 44ec: 7f 4f 7b... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 44f8: 00 00 00... ...
    dfb   0,   0,   0,   0, $7c, $7f,   0,   0,   0,   0,   0,   0    ; 4504: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4510: 00 00 00... ...
    dfb   0,   0, $70, $0f,   0,   0,   0,   0,   0,   0,   0,   0    ; 451c: 00 00 70... ...
    dfb   0,   0,   0,   0,   0,   7,   0,   0,   0,   0,   0, $40    ; 4528: 00 00 00... ...
    dfb $7f,   3,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4534: 7f 03 00... ...
    dfb   4,   0,   2,   2,   0,   2,   0, $7f,   6,   0, $40,   0    ; 4540: 04 00 02... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 454c: 00 00 00... ...
    dfb   0, $78, $7b, $21, $3d, $6f, $2f, $3f, $19, $7c, $7f, $3f    ; 4558: 00 78 7b... ...
    dfb $7c, $7f,   1, $3c, $7e, $5f, $7d, $7f, $7f, $4f, $1f, $78    ; 4564: 7c 7f 01... ...
    dfb $0f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4570: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 457c: 00 00 00... ...
    dfb $40, $3f, $60, $6f, $7f, $7f, $0e,   0,   0,   0,   0,   0    ; 4588: 40 3f 60... ...
    dfb   0,   0,   0,   0,   0, $40, $7c, $7e, $7c, $40, $7f,   0    ; 4594: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $62    ; 45a0: 00 00 00... ...
    dfb $10,   9,   0,   0,   0,   0,   0,   0,   0,   3,   0,   0    ; 45ac: 10 09 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $7c, $7f, $7f    ; 45b8: 00 00 00... ...
    dfb   1,   0, $7e, $7a, $0f,   0, $7c,   3,   0,   0,   0,   0    ; 45c4: 01 00 7e... ...
    dfb   0,   0,   0,   2,   0,   0,   0,   0, $7f, $7d, $67, $61    ; 45d0: 00 00 00... ...
    dfb $7f, $63, $3f, $70, $34,   0, $60, $7f, $78, $7f, $7f, $78    ; 45dc: 7f 63 3f... ...
    dfb $7c, $55, $7f, $7f, $7f, $4f, $60, $7f, $0f,   0,   0,   0    ; 45e8: 7c 55 7f... ...
    dfb $22,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 45f4: 22 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $78, $7f,   1    ; 4600: 00 00 00... ...
    dfb $7c, $7f, $7f, $77, $7f, $7e, $7f,   7, $78, $7f, $7d,   7    ; 460c: 7c 7f 7f... ...
    dfb $7c, $60, $63, $6f, $77, $3f,   0,   0,   0,   0,   0,   0    ; 4618: 7c 60 63... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $78    ; 4624: 00 00 00... ...
    dfb   7,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4630: 07 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $7c, $7c, $1f    ; 463c: 00 00 00... ...
    dfb   0, $40,   4,   0,   0,   0,   0,   0,   0,   0,   0, $20    ; 4648: 00 40 04... ...
    dfb   2,   0,   0, $38, $7f, $37, $39, $7f, $78, $7f, $71, $5d    ; 4654: 02 00 00... ...
    dfb $6f, $61, $7f, $7f, $63, $7f, $7f, $61, $73, $7f, $7f, $7f    ; 4660: 6f 61 7f... ...
    dfb $7f, $79, $7f, $5f, $0f,   0,   0,   0, $22,   0,   0,   0    ; 466c: 7f 79 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4678: 00 00 00... ...
    dfb $40, $0a,   0,   0,   0, $40, $20,   0, $20,   8, $40, $18    ; 4684: 40 0a 00... ...
    dfb $62,   8,   0,   9, $64, $11, $12, $22,   8, $21, $44, $42    ; 4690: 62 08 00... ...
    dfb $11,   0,   0,   0,   0,   0, $10,   0,   0,   0,   0,   0    ; 469c: 11 00 00... ...
    dfb   0,   0,   0, $40, $40, $0f,   0, $38, $7b,   3,   0,   0    ; 46a8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 46b4: 00 00 00... ...
    dfb   0,   0, $66, $7f, $7b, $7e, $0f,   0,   0,   0,   0,   0    ; 46c0: 00 00 66... ...
    dfb $10,   1,   0,   0,   0,   0,   0, $7e,   3,   0,   0, $78    ; 46cc: 10 01 00... ...
    dfb   7, $70, $2f, $7f, $7e, $78, $7f, $68, $3f, $47, $7f, $7f    ; 46d8: 07 70 2f... ...
    dfb $4f,   7,   0, $60, $7e, $73, $7f, $7f, $1f, $7f, $7f, $7f    ; 46e4: 4f 07 00... ...
    dfb $0f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 46f0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   1,   0,   0    ; 46fc: 00 00 00... ...
    dfb   0,   0,   8,   4,   0,   4,   3, $0c,   9, $66, $1e,   8    ; 4708: 00 00 08... ...
    dfb   4,   7,   8, $25, $10, $14, $14,   4, $11,   0,   0,   0    ; 4714: 04 07 08... ...
    dfb   0,   0, $40,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4720: 00 00 40... ...
    dfb   0,   0,   0, $70, $7f, $7a,   3,   0,   0,   0,   0,   0    ; 472c: 00 00 00... ...
    dfb   0,   0, $70, $73, $3f,   0, $60, $7f, $7f, $73,   0,   0    ; 4738: 00 00 70... ...
    dfb $7f,   3, $4f, $0f,   0,   0,   0,   0, $1e,   0,   0,   0    ; 4744: 7f 03 4f... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $78, $77,   7, $7c, $7e    ; 4750: 00 00 00... ...
    dfb $7f, $7e,   0, $6c, $7f, $37, $7c, $3f, $70, $63, $7f, $7f    ; 475c: 7f 7e 00... ...
    dfb $78, $72, $7f, $7f, $7f, $7c, $7f, $7f, $0f,   0,   0,   0    ; 4768: 78 72 7f... ...
    dfb   2,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4774: 02 01 00... ...
    dfb   0,   0,   0,   0,   0,   4,   0,   0,   0,   0,   0,   0    ; 4780: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 478c: 00 00 00... ...
    dfb   0,   0, $7e, $1f, $0c,   0,   0,   0,   0,   0, $40,   0    ; 4798: 00 00 7e... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $60,   6,   0,   0    ; 47a4: 00 00 00... ...
    dfb   0, $7f, $73, $77,   7,   0,   0,   0, $40, $6f, $3f, $7e    ; 47b0: 00 7f 73... ...
    dfb $7b, $7f, $13, $78, $7b, $3f, $7c, $3f, $32,   0,   0,   0    ; 47bc: 7b 7f 13... ...
    dfb   0,   0,   0,   0,   2,   0,   0,   0,   0,   0,   0,   0    ; 47c8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 47d4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 47e0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 47ec: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 47f8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4804: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4810: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 481c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $1e,   0    ; 4828: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $7c,   0,   0    ; 4834: 00 00 00... ...
    dfb   4,   0,   0,   0, $3e,   1,   0,   0,   0,   0, $44,   0    ; 4840: 04 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   2,   0,   0,   0,   0    ; 484c: 00 00 00... ...
    dfb   0, $7c, $7b, $57, $0f,   0,   0, $38, $38,   0,   0, $44    ; 4858: 00 7c 7b... ...
    dfb $7f, $7f, $47, $79, $1f, $3b, $7f, $3f, $78, $1f, $33, $7c    ; 4864: 7f 7f 47... ...
    dfb $0f,   0,   0,   0, $22,   0,   0,   0,   0,   0,   0,   0    ; 4870: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 487c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4888: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4894: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 48a0: 00 00 00... ...
    dfb $20,   0,   0,   0,   0,   0, $40, $1f,   0,   0,   0,   0    ; 48ac: 20 00 00... ...
    dfb   0,   0,   0,   0,   0,   0, $78, $7f, $7f,   3, $60, $1f    ; 48b8: 00 00 00... ...
    dfb   0,   2,   0, $40, $0f,   0, $54,   0,   0,   0,   0,   0    ; 48c4: 00 02 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $47, $0f, $70, $7b    ; 48d0: 00 00 00... ...
    dfb $7f, $1f, $7f, $63,   5, $7f, $7f, $1f, $7f, $7f, $1f, $4e    ; 48dc: 7f 1f 7f... ...
    dfb $7f, $67, $0e, $70, $7f, $4f, $71, $41, $0f,   0,   0,   0    ; 48e8: 7f 67 0e... ...
    dfb $7e,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 48f4: 7e 01 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $78, $7f, $0f,   0    ; 4900: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 490c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0, $7e,   7,   0,   0,   0,   0    ; 4918: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40,   8,   0,   0    ; 4924: 00 00 00... ...
    dfb   0,   0,   0,   0, $7f,   1,   0,   0,   0,   0,   0,   0    ; 4930: 00 00 00... ...
    dfb   0,   0,   0,   0,   4,   0,   0,   2,   0,   2, $40, $3f    ; 493c: 00 00 00... ...
    dfb $0b,   0, $3c,   0,   0,   0,   0,   0,   0,   0,   0, $20    ; 4948: 0b 00 3c... ...
    dfb   0,   0,   0,   0,   0, $7c, $7d, $5d, $4b, $76, $2f, $3f    ; 4954: 00 00 00... ...
    dfb $19, $7c, $7f, $3f, $7c,   7,   0, $3c, $7e, $2f, $7d, $7f    ; 4960: 19 7c 7f... ...
    dfb $7f, $4f, $0f, $7c, $0f,   0,   0,   0, $22,   0,   0,   0    ; 496c: 7f 4f 0f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4978: 00 00 00... ...
    dfb   0,   0,   0,   0, $40, $3f, $60, $6f, $7f, $7f, $0f,   0    ; 4984: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $7e, $7e, $7e    ; 4990: 00 00 00... ...
    dfb   2, $40, $3f,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 499c: 02 40 3f... ...
    dfb   0,   0,   0,   0, $10,   9,   0,   0,   0,   0,   0,   0    ; 49a8: 00 00 00... ...
    dfb   0,   4,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 49b4: 00 04 00... ...
    dfb   0, $70, $7f, $7f,   0,   0, $3f, $7d, $0f,   0, $28,   0    ; 49c0: 00 70 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   4,   0,   0,   0, $40    ; 49cc: 00 00 00... ...
    dfb $7f, $7e, $6f, $63, $7f, $47, $7f, $1f, $37,   0, $7f, $7f    ; 49d8: 7f 7e 6f... ...
    dfb $78, $7f, $7f, $70, $3c, $6a, $7f, $7f, $7f, $4f, $60, $7f    ; 49e4: 78 7f 7f... ...
    dfb $0f,   0,   0,   0, $22,   0,   0,   0,   0,   0,   0,   0    ; 49f0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 49fc: 00 00 00... ...
    dfb   0, $78, $7f,   0, $7c, $7f, $7f, $6f, $7b, $41, $7e, $3f    ; 4a08: 00 78 7f... ...
    dfb $7f, $7f, $7c,   7, $7e, $70, $63, $77, $77, $0f,   0,   0    ; 4a14: 7f 7f 7c... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $1e    ; 4a20: 00 00 00... ...
    dfb   0,   0,   0, $78, $0f,   0,   0,   0,   0,   0,   0,   0    ; 4a2c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4a38: 00 00 00... ...
    dfb   0, $3e, $7e, $0f,   0, $40,   4,   0,   0,   0,   0,   0    ; 4a44: 00 3e 7e... ...
    dfb   0,   0,   0, $1e,   0,   0,   0, $58, $7f, $5b, $79, $7e    ; 4a50: 00 00 00... ...
    dfb $71, $7f, $63, $65, $47, $61, $7f, $7f, $63, $7f, $7f, $63    ; 4a5c: 71 7f 63... ...
    dfb $67, $7f, $7f, $7f, $7f, $7c, $7f, $3f, $0e,   0,   0,   0    ; 4a68: 67 7f 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4a74: 00 00 00... ...
    dfb   0,   0,   0,   0, $40, $0a,   0,   0,   0,   0, $41,   0    ; 4a80: 00 00 00... ...
    dfb $40,   8,   0, $31, $60,   8,   0,   9, $34, $11, $11, $22    ; 4a8c: 40 08 00... ...
    dfb   4, $11, $44, $21, $11,   0,   0,   0,   0,   0,   8,   0    ; 4a98: 04 11 44... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $40,   0,   0,   0, $78    ; 4aa4: 00 00 00... ...
    dfb $7a,   7,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4ab0: 7a 07 00... ...
    dfb   0,   0,   0,   0,   0, $60, $5f, $7f, $3d, $7f,   7,   0    ; 4abc: 00 00 00... ...
    dfb   0,   0,   0,   0, $60,   0,   0,   0,   0,   0,   0,   0    ; 4ac8: 00 00 00... ...
    dfb   0,   0,   0, $78, $0f, $70, $1f, $7f, $7e, $71, $7f, $61    ; 4ad4: 00 00 00... ...
    dfb $3f, $47, $7f, $7f,   3,   0,   0, $7f, $7e, $73, $7f, $7f    ; 4ae0: 3f 47 7f... ...
    dfb $1f, $7f, $7f, $7f, $0f,   0,   0,   0, $1c,   0,   0,   0    ; 4aec: 1f 7f 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4af8: 00 00 00... ...
    dfb $40, $0f,   0,   0,   0,   0,   8,   8,   0,   4,   3, $0c    ; 4b04: 40 0f 00... ...
    dfb $72, $1b,   0, $10,   4,   0, $78, $22, $10, $0c, $14,   2    ; 4b10: 72 1b 00... ...
    dfb $11,   0,   0,   0,   0,   0, $20,   0,   0,   0,   0,   0    ; 4b1c: 11 00 00... ...
    dfb   0,   0,   0,   0,   0,   3,   0, $60, $7f, $75,   7,   0    ; 4b28: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0, $78, $0d, $7f,   1, $7c, $7f    ; 4b34: 00 00 00... ...
    dfb $0f, $60,   1,   0, $7c,   1, $78, $1f,   0,   0,   0,   0    ; 4b40: 0f 60 01... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $11,   0,   0,   0, $78    ; 4b4c: 00 00 00... ...
    dfb $7b, $0f, $38, $7f, $7f, $7d,   0, $76, $7f, $77, $7f, $40    ; 4b58: 7b 0f 38... ...
    dfb $47, $7d, $7f, $0f, $7f, $73, $7f, $7f, $7f, $79, $7f, $7f    ; 4b64: 47 7d 7f... ...
    dfb $0f,   0,   0,   0, $7e,   1,   0,   0,   0,   0,   0,   0    ; 4b70: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4b7c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4b88: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $60,   1, $60,   0,   0,   0,   0    ; 4b94: 00 00 00... ...
    dfb   0,   0, $78,   3,   0,   0,   0,   0,   0,   0,   0,   0    ; 4ba0: 00 00 78... ...
    dfb $10,   9,   0,   0,   0, $7e, $67, $77,   3,   0,   0, $60    ; 4bac: 10 09 00... ...
    dfb $7f, $77,   1, $7f, $7b, $7f, $37, $78,   3,   0, $7f, $3f    ; 4bb8: 7f 77 01... ...
    dfb $46,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4bc4: 46 01 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4bd0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4bdc: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4be8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4bf4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c00: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c0c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c18: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   4,   0,   0    ; 4c24: 00 00 00... ...
    dfb   0,   0, $3e,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c30: 00 00 3e... ...
    dfb   0, $78,   1,   0,   2,   0,   0,   7, $3c,   1,   0,   0    ; 4c3c: 00 78 01... ...
    dfb   0,   0, $44,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c48: 00 00 44... ...
    dfb   0,   0,   0,   0,   0, $7f, $77, $2f, $0f,   0, $40, $47    ; 4c54: 00 00 00... ...
    dfb $0d,   0, $78, $47, $7f, $7f, $47, $79,   1, $3b, $7e, $47    ; 4c60: 0d 00 78... ...
    dfb $79, $3f, $4e, $71, $0f,   0,   0,   0, $22,   0,   0,   0    ; 4c6c: 79 3f 4e... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c78: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c84: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c90: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4c9c: 00 00 00... ...
    dfb   0,   0,   0,   0, $10,   2,   0,   0,   0,   0,   0, $3f    ; 4ca8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $48, $7f    ; 4cb4: 00 00 00... ...
    dfb $7f,   7,   0,   2,   0,   4,   0, $60, $0f,   0, $30,   0    ; 4cc0: 7f 07 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $7e,   1,   0,   0,   0    ; 4ccc: 00 00 00... ...
    dfb $63,   7, $78, $7d, $7f, $67, $7f, $7c,   5, $7f, $7f, $1f    ; 4cd8: 63 07 78... ...
    dfb $7e, $7f, $1f, $4e, $7f, $0f,   0, $7e, $7f, $1f, $65,   0    ; 4ce4: 7e 7f 1f... ...
    dfb $0f,   0,   0,   0, $40,   0,   0,   0,   0,   0,   0,   0    ; 4cf0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4cfc: 00 00 00... ...
    dfb $78, $7f, $7f,   3,   0,   0,   0,   0,   0,   0,   0,   0    ; 4d08: 78 7f 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $78, $7f,   7    ; 4d14: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4d20: 00 00 00... ...
    dfb $40,   8,   0,   0,   0,   0,   0,   0, $7e,   0,   0,   0    ; 4d2c: 40 08 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $78, $7f, $7f, $7f    ; 4d38: 00 00 00... ...
    dfb $7f,   1, $40, $5f, $0d,   0,   0,   0,   0,   0,   0,   0    ; 4d44: 7f 01 40... ...
    dfb   0,   0, $40, $3e,   0,   0,   0,   0,   0, $7f, $7e, $3b    ; 4d50: 00 00 40... ...
    dfb $43, $7a, $2f,   3, $19, $7c, $7f, $3f, $1c,   0,   0, $38    ; 4d5c: 43 7a 2f... ...
    dfb $7e, $2f, $7d, $7f, $7f, $1f, $0f, $7c, $0f,   0,   0,   0    ; 4d68: 7e 2f 7d... ...
    dfb $3e,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4d74: 3e 01 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $7f, $70, $4f    ; 4d80: 00 00 00... ...
    dfb $7f, $7f, $1f, $3c,   0,   0,   0,   0,   0,   0,   0,   0    ; 4d8c: 7f 7f 1f... ...
    dfb $70, $3f, $3f, $7f, $3e, $60, $1f,   0,   0,   0,   0,   0    ; 4d98: 70 3f 3f... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $36, $10,   9,   0,   8    ; 4da4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   8,   0,   0,   0,   0,   0,   0    ; 4db0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $60, $7f, $1f,   0, $40, $5f, $7e    ; 4dbc: 00 00 00... ...
    dfb $0f,   0, $44,   0,   0,   0,   0,   0,   0,   0,   0, $3e    ; 4dc8: 0f 00 44... ...
    dfb   0,   0,   0, $60, $1f, $7f, $5f, $43, $7f, $0f, $7f, $67    ; 4dd4: 00 00 00... ...
    dfb $29, $70, $7f, $7f, $78, $7f, $7f, $70, $4c, $75, $7f, $7f    ; 4de0: 29 70 7f... ...
    dfb $7f, $4f, $40, $7f, $0f,   0,   0,   0,   4,   0,   0,   0    ; 4dec: 7f 4f 40... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4df8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $78, $37,   0, $78, $7f, $7f, $6f    ; 4e04: 00 00 00... ...
    dfb $7f,   1, $78, $3f, $7f, $7f, $7e,   7, $3e, $70, $63, $77    ; 4e10: 7f 01 78... ...
    dfb $6b,   3,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4e1c: 6b 03 00... ...
    dfb   0,   0,   0, $29,   0, $0f,   0, $70, $0f,   0,   0,   0    ; 4e28: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4e34: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $1f, $7f,   7,   0, $40,   4,   0    ; 4e40: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $68    ; 4e4c: 00 00 00... ...
    dfb $7f, $65, $79, $7e, $63, $7f, $43, $75, $5b, $61, $7f, $7f    ; 4e58: 7f 65 79... ...
    dfb $63, $7f, $7f, $63, $4f, $7f, $7f, $7f, $7f, $7c, $7f, $7f    ; 4e64: 63 7f 7f... ...
    dfb $0d,   0,   0,   0, $7e,   1,   0,   0,   0,   0,   0,   0    ; 4e70: 0d 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   7,   0,   0    ; 4e7c: 00 00 00... ...
    dfb   0,   0, $41,   0, $40, $10,   0, $51, $40, $10,   0, $12    ; 4e88: 00 00 41... ...
    dfb $32, $49, $10, $12, $44, $10, $22, $21, $11,   0,   0,   0    ; 4e94: 32 49 10... ...
    dfb   0,   0, $7c,   3,   0,   0,   0,   0,   0,   0,   0, $7f    ; 4ea0: 00 00 7c... ...
    dfb   0,   8,   0, $78, $75, $0f,   0,   0,   0,   0,   0,   0    ; 4eac: 00 08 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $7c, $3f, $7e    ; 4eb8: 00 00 00... ...
    dfb $5d, $7f,   3,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4ec4: 5d 7f 03... ...
    dfb   0,   0,   0, $1c,   0,   0,   0, $78, $1f, $60, $3f, $7e    ; 4ed0: 00 00 00... ...
    dfb $7d, $61, $7f, $63, $7f,   6, $7f, $0f,   0,   0, $7e, $7f    ; 4edc: 7d 61 7f... ...
    dfb $7e, $73, $7f, $7f, $1f, $7f, $7f, $7f, $0f,   0,   0,   0    ; 4ee8: 7e 73 7f... ...
    dfb $2a,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4ef4: 2a 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $10,   8    ; 4f00: 00 00 00... ...
    dfb   0,   8,   6, $78,   3,   0,   0, $10,   2,   0,   0, $1e    ; 4f0c: 00 08 06... ...
    dfb $10, $0a, $0a,   2, $11,   0,   0,   0,   0,   0,   0,   0    ; 4f18: 10 0a 0a... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40, $0a,   0, $40    ; 4f24: 00 00 00... ...
    dfb $7f, $6b, $0f,   0,   0,   0,   0,   0,   0,   0, $7c, $7e    ; 4f30: 7f 6b 0f... ...
    dfb $7c, $47, $7f,   3, $60, $61,   3,   0, $78,   0, $40, $0f    ; 4f3c: 7c 47 7f... ...
    dfb   0,   0,   0,   0, $22,   0,   0,   0,   0,   0, $40, $20    ; 4f48: 00 00 00... ...
    dfb   0,   0,   0, $78, $7d, $1f, $50, $7f, $7f,   3,   0, $7a    ; 4f54: 00 00 00... ...
    dfb $7f, $6f,   3, $3f, $38, $7b, $7f, $73, $7f, $73, $7f, $7f    ; 4f60: 7f 6f 03... ...
    dfb $7f, $79, $7f, $7f, $0f,   0,   0,   0,   2,   0,   0,   0    ; 4f6c: 7f 79 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4f78: 00 00 00... ...
    dfb $40,   7,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4f84: 40 07 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $1c,   0,   0    ; 4f90: 00 00 00... ...
    dfb   3,   0,   0,   0,   0,   0, $44,   0,   0,   0,   0,   0    ; 4f9c: 03 00 00... ...
    dfb   0,   0,   0,   0, $10,   9,   0,   0,   0, $7c, $4f, $6f    ; 4fa8: 00 00 00... ...
    dfb   1,   0, $60, $7f, $7f, $1b, $6c, $7f, $7b, $1f, $68, $79    ; 4fb4: 01 00 60... ...
    dfb $67, $3f, $7f, $7f, $0c,   7,   0,   0,   0,   0,   0,   0    ; 4fc0: 67 3f 7f... ...
    dfb $22,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4fcc: 22 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4fd8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4fe4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4ff0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 4ffc: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5008: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5014: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5020: 00 00 00... ...
    dfb $40,   8,   0,   0,   0,   0, $7e,   0,   0,   0,   0,   0    ; 502c: 40 08 00... ...
    dfb   0,   0,   0,   0,   0, $70,   7,   0,   2,   0,   0,   2    ; 5038: 00 00 00... ...
    dfb $3e,   1,   0,   0,   0,   0,   8,   0,   0,   0,   0,   0    ; 5044: 3e 01 00... ...
    dfb   0,   0,   0, $3c,   0,   0,   0,   0, $40, $7f, $6f, $5f    ; 5050: 00 00 00... ...
    dfb $1e,   0, $3e, $78,   6, $60, $7f, $47, $7f, $7f, $47, $39    ; 505c: 1e 00 3e... ...
    dfb $3c, $3a,   1, $78, $79, $1f, $3c, $0c, $0f,   0,   0,   0    ; 5068: 3c 3a 01... ...
    dfb $1c,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5074: 1c 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5080: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 508c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5098: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $10,   2,   0,   0    ; 50a4: 00 00 00... ...
    dfb   0,   0,   0, $7e,   0,   0,   0,   0,   0,   0,   0,   0    ; 50b0: 00 00 00... ...
    dfb   0,   0,   4, $38,   1, $0f,   0,   2,   0,   4,   0, $70    ; 50bc: 00 00 04... ...
    dfb $0f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $14    ; 50c8: 0f 00 00... ...
    dfb   2,   0,   0, $40, $7f,   1, $7c, $7e, $7f, $79, $1f,   0    ; 50d4: 02 00 00... ...
    dfb   5, $7f, $7f, $1f, $7e, $7f, $1f, $4e, $7f, $1f, $70, $7f    ; 50e0: 05 7f 7f... ...
    dfb $7f, $1f, $1d, $40, $0f,   0,   0,   0, $20,   0,   0,   0    ; 50ec: 7f 1f 1d... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 50f8: 00 00 00... ...
    dfb   0,   0,   0,   0, $70, $7f, $7f, $1f,   0,   0,   0,   0    ; 5104: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5110: 00 00 00... ...
    dfb $60, $7f, $7f,   7,   0,   0,   0,   0,   0,   0,   0,   0    ; 511c: 60 7f 7f... ...
    dfb   0,   0,   0, $46, $40,   8,   0,   0,   0,   0,   0,   0    ; 5128: 00 00 00... ...
    dfb $1e,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5134: 1e 01 00... ...
    dfb $70, $7f, $7f, $7f, $7f,   0, $60, $6f, $0e,   0,   0,   0    ; 5140: 70 7f 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $22,   0,   0,   0,   0    ; 514c: 00 00 00... ...
    dfb $40, $3f, $7f, $3b, $37, $79, $2f, $0c, $19, $7c, $7f, $1f    ; 5158: 40 3f 7f... ...
    dfb   0,   0, $30, $38, $7e, $2f, $7e, $7f, $7f, $1f,   7, $7e    ; 5164: 00 00 30... ...
    dfb $0f,   0,   0,   0,   2,   0,   0,   0,   0,   0,   0,   0    ; 5170: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 517c: 00 00 00... ...
    dfb   0, $7f, $70, $4f, $1f, $78, $1e, $7c, $0f,   0,   0,   0    ; 5188: 00 7f 70... ...
    dfb   0,   0,   0,   0, $7f, $3f, $7f, $3f, $1f, $70, $1f,   0    ; 5194: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $49    ; 51a0: 00 00 00... ...
    dfb $10,   9,   0, $18,   0,   0,   0,   0,   0, $10,   0,   0    ; 51ac: 10 09 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $38,   0    ; 51b8: 00 00 00... ...
    dfb   0, $60, $2f, $7f,   7,   0, $44,   0,   0,   0,   0,   0    ; 51c4: 00 60 2f... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $70, $6f, $7f, $3f,   7    ; 51d0: 00 00 00... ...
    dfb $7f, $0f, $7f, $77, $6e, $70, $7f, $7f, $71, $7f, $7f, $71    ; 51dc: 7f 0f 7f... ...
    dfb $30, $7a, $7f, $7f, $7f, $4f, $38, $7f, $0f,   0,   0,   0    ; 51e8: 30 7a 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 51f4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $70, $0f,   0    ; 5200: 00 00 00... ...
    dfb $78, $7f, $7f, $5f, $77, $0f, $60, $3f, $7f, $3c, $7e,   7    ; 520c: 78 7f 7f... ...
    dfb $3f, $78, $71, $7b, $1b,   0,   0,   0,   0,   0,   0,   0    ; 5218: 3f 78 71... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $49, $40,   0,   0, $68    ; 5224: 00 00 00... ...
    dfb $1f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5230: 1f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40, $4f, $7f,   3    ; 523c: 00 00 00... ...
    dfb   0, $40,   8,   0,   0,   0,   0,   0,   0,   0,   0, $1c    ; 5248: 00 40 08... ...
    dfb   0,   0,   0, $70, $7f, $7a, $74, $7e, $43, $7f, $47, $79    ; 5254: 00 00 00... ...
    dfb $5c, $43, $7f, $7f, $63, $7f, $7f, $43, $40, $7f, $7f, $7f    ; 5260: 5c 43 7f... ...
    dfb $3f, $7e, $7f, $7f, $0b,   0,   0,   0, $10,   0,   0,   0    ; 526c: 3f 7e 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5278: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   2,   1,   0, $11,   0, $22    ; 5284: 00 00 00... ...
    dfb $41, $11,   0, $12, $32, $49, $10, $11, $42,   8, $62, $10    ; 5290: 41 11 00... ...
    dfb $11,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 529c: 11 00 00... ...
    dfb   0,   0,   0, $42,   0,   7,   0, $78, $6b, $1f,   0,   0    ; 52a8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 52b4: 00 00 00... ...
    dfb $40, $7f, $7f, $71, $6e, $7f,   5,   0,   0,   0,   0,   0    ; 52c0: 40 7f 7f... ...
    dfb $7e,   1,   0,   0,   0,   0,   0, $22,   0,   0,   0, $78    ; 52cc: 7e 01 00... ...
    dfb $3f, $40, $3f, $7e, $7b, $43, $7f, $43, $7f,   6, $3f,   0    ; 52d8: 3f 40 3f... ...
    dfb   0, $70, $7f, $0f, $7d, $73, $7f, $7f, $1f, $7f, $7f, $7f    ; 52e4: 00 70 7f... ...
    dfb $0f,   0,   0,   0, $2a,   0,   0,   0,   0,   0,   0,   0    ; 52f0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   8,   0,   0    ; 52fc: 00 00 00... ...
    dfb   0,   0, $10, $10,   0,   8, $7e, $0f,   0,   0,   0, $20    ; 5308: 00 00 10... ...
    dfb   2,   0,   0,   0, $60, $47, $0b,   1, $11,   0,   0,   0    ; 5314: 02 00 00... ...
    dfb   0,   0, $44,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5320: 00 00 44... ...
    dfb $40, $0a,   0,   0, $7f, $57, $1f,   0,   0,   0,   0,   0    ; 532c: 40 0a 00... ...
    dfb   0,   0, $1e, $7f, $7e, $6f, $3f,   0,   0,   0,   0,   0    ; 5338: 00 00 1e... ...
    dfb $38,   0,   0,   0,   0,   0,   0,   0, $3e,   1,   0,   0    ; 5344: 38 00 00... ...
    dfb   0,   0, $40, $20,   0,   0,   0, $78, $7d, $3f, $60, $7f    ; 5350: 00 00 40... ...
    dfb $7f, $7f,   1, $7c, $7f, $0f, $7c, $40, $7f, $7a, $7f, $7c    ; 535c: 7f 7f 01... ...
    dfb $7f, $71, $7f, $7f, $7f, $73, $7f, $7f, $0f,   0,   0,   0    ; 5368: 7f 71 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5374: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   8,   0,   0,   0,   0,   0,   0    ; 5380: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 538c: 00 00 00... ...
    dfb   0,   2,   0,   0,   4,   0,   0,   0,   0,   0, $44,   0    ; 5398: 00 02 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $10,   9,   0,   0    ; 53a4: 00 00 00... ...
    dfb   0, $78, $1f, $5f,   0, $70, $7f, $7f, $7f, $61, $6f, $7f    ; 53b0: 00 78 1f... ...
    dfb $37,   0, $60, $79, $67, $5f, $7f, $3f, $3c, $3e,   0,   0    ; 53bc: 37 00 60... ...
    dfb   0,   0,   0,   0, $3e,   1,   0,   0,   0,   0,   0,   0    ; 53c8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 53d4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 53e0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 53ec: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 53f8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5404: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5410: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 541c: 00 00 00... ...
    dfb   0,   0,   0,   0, $40,   8,   0,   0,   0,   0, $7c,   1    ; 5428: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $40, $0f,   0    ; 5434: 00 00 00... ...
    dfb   2,   0,   0,   2, $1e,   2,   0,   0,   0,   0,   0,   0    ; 5440: 02 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   2,   0,   0,   0,   0    ; 544c: 00 00 00... ...
    dfb $60, $7f, $47, $5f, $7d, $60, $41, $7f,   2, $7f, $7f, $4f    ; 5458: 60 7f 47... ...
    dfb $7f, $7f, $0f, $13,   3, $7a, $7c, $7f, $79, $1f, $73, $73    ; 5464: 7f 7f 0f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5470: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 547c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5488: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5494: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 54a0: 00 00 00... ...
    dfb $60, $3f,   0,   0,   0,   0,   0, $7c,   1,   0,   0,   0    ; 54ac: 60 3f 00... ...
    dfb   0,   0,   0,   0,   0,   0,   2, $48,   1, $1c,   0,   2    ; 54b8: 00 00 00... ...
    dfb   0,   4,   0, $78, $0f,   0, $7c,   0,   0,   0,   0,   0    ; 54c4: 00 04 00... ...
    dfb   0,   0,   0, $22,   2,   0,   0, $40, $3f,   0, $3f, $7f    ; 54d0: 00 00 00... ...
    dfb $7f, $7e, $27,   1, $0d, $7e, $7f, $1f, $7e, $7f, $1f, $4e    ; 54dc: 7f 7e 27... ...
    dfb $7f, $3f, $7f, $7f, $7f, $3f, $7e, $60, $0f,   0,   0,   0    ; 54e8: 7f 3f 7f... ...
    dfb $10,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 54f4: 10 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $70, $7f, $7f, $6f    ; 5500: 00 00 00... ...
    dfb   3,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 550c: 03 00 00... ...
    dfb   0,   0,   0,   0, $78, $7f, $7f,   3,   0,   0,   0,   0    ; 5518: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $49, $40,   8,   0,   0    ; 5524: 00 00 00... ...
    dfb   0,   0,   0,   0, $7e,   1,   0,   0,   0,   0,   0,   0    ; 5530: 00 00 00... ...
    dfb   0,   0,   0,   0, $60, $7f, $7f, $7f, $3f,   0, $70, $37    ; 553c: 00 00 00... ...
    dfb $0f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5548: 0f 00 00... ...
    dfb   0,   0,   0,   0, $60, $5f, $7f, $75, $76, $78, $6f, $70    ; 5554: 00 00 00... ...
    dfb $18, $7c, $7f,   1,   0, $60, $3f, $38, $7e, $6f, $7e, $7f    ; 5560: 18 7c 7f... ...
    dfb $7f, $1f,   7, $7e, $0f,   0,   0,   0,   0,   0,   0,   0    ; 556c: 7f 1f 07... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5578: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $7e, $7f, $0f, $1f,   0, $7e, $78    ; 5584: 00 00 00... ...
    dfb $5e,   1,   0,   0,   0,   0,   0, $0e, $7f, $5f, $1f, $5e    ; 5590: 5e 01 00... ...
    dfb $1f, $7c, $0f,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 559c: 1f 7c 0f... ...
    dfb   0,   0,   0, $49, $60,   4,   0, $38,   0,   0,   0,   0    ; 55a8: 00 00 00... ...
    dfb   0, $20,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 55b4: 00 20 00... ...
    dfb   0,   0,   0,   0,   0, $60, $57, $7f,   3,   0, $44,   0    ; 55c0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $7e,   1,   0,   0, $78    ; 55cc: 00 00 00... ...
    dfb $77, $7f, $3f, $0f, $7f, $1f, $7e, $1b, $6f, $70, $7f, $7f    ; 55d8: 77 7f 3f... ...
    dfb $71, $7f, $7f, $71, $0c, $7d, $7f, $7f, $7f, $4f, $78, $7e    ; 55e4: 71 7f 7f... ...
    dfb $0f,   0,   0,   0, $1c,   0,   0,   0,   0,   0,   0,   0    ; 55f0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   3,   0,   0    ; 55fc: 00 00 00... ...
    dfb   0, $70, $0f,   0, $78, $7f, $6f, $7f, $7f, $7f, $63,   3    ; 5608: 00 70 0f... ...
    dfb $78, $3e, $7f,   7, $1f, $7c, $71, $7f, $1d,   0,   0,   0    ; 5614: 78 3e 7f... ...
    dfb   0,   0, $7c,   3,   0,   0,   0,   0,   0,   0,   0, $49    ; 5620: 00 00 7c... ...
    dfb $40,   0,   0, $58, $3f,   0,   0,   0,   0,   0,   0,   0    ; 562c: 40 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $60, $3f,   0    ; 5638: 00 00 00... ...
    dfb $60, $67, $7f,   1,   0,   0, $7f,   0, $7e,   1,   0,   0    ; 5644: 60 67 7f... ...
    dfb   0,   0,   0, $22,   0,   0,   0, $78, $3f, $7d, $72, $7d    ; 5650: 00 00 00... ...
    dfb   7, $7f, $0f, $3d, $5f, $43, $7f, $7f, $67, $7f, $7f, $43    ; 565c: 07 7f 0f... ...
    dfb $1e, $7f, $7f, $7f, $3f, $7e, $7f, $7f,   7,   0,   0,   0    ; 5668: 1e 7f 7f... ...
    dfb $20,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5674: 20 00 00... ...
    dfb   0,   0,   0,   0,   0,   1,   0,   0,   0,   0,   2,   1    ; 5680: 00 00 00... ...
    dfb   0, $21,   0, $22, $41, $11,   0, $22, $29, $25, $10,   9    ; 568c: 00 21 00... ...
    dfb $42,   8, $51, $10, $11,   0,   0,   0,   0,   0, $7c,   0    ; 5698: 42 08 51... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $44, $40, $0a,   0, $78    ; 56a4: 00 00 00... ...
    dfb $57, $3f,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 56b0: 57 3f 00... ...
    dfb   0,   0,   0,   0, $78, $7f, $1f, $20, $77, $7f, $3e,   0    ; 56bc: 00 00 00... ...
    dfb   0,   0,   0,   0, $10,   0,   0,   0,   0,   0,   0, $22    ; 56c8: 00 00 00... ...
    dfb   0,   0,   0, $78, $3f,   0, $7f, $7c, $77,   7, $7f, $51    ; 56d4: 00 00 00... ...
    dfb $7f,   6,   1,   0, $40, $7f, $3f,   0, $7b, $73, $7f, $7f    ; 56e0: 7f 06 01... ...
    dfb $1f, $7f, $7f, $7f, $0f,   0,   0,   0, $2a,   0,   0,   0    ; 56ec: 1f 7f 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 56f8: 00 00 00... ...
    dfb   0,   7,   0,   0,   0,   0, $20, $10,   0, $70,   3,   0    ; 5704: 00 07 00... ...
    dfb   0,   0,   0, $20,   1,   0,   0,   0,   0, $3c,   4,   1    ; 5710: 00 00 00... ...
    dfb $11,   0,   0,   0,   0,   0, $7c,   2,   0,   0,   0,   0    ; 571c: 11 00 00... ...
    dfb   0,   0,   0,   0, $40, $0a,   0,   0, $7e, $2f, $3f,   0    ; 5728: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0, $4f, $3f, $7f, $5f,   0,   0    ; 5734: 00 00 00... ...
    dfb $40, $43,   3,   0, $18,   0,   0,   0,   0,   0,   0,   0    ; 5740: 40 43 03... ...
    dfb   2,   0,   0,   0,   0,   0, $40, $20,   0,   0,   0, $78    ; 574c: 02 00 00... ...
    dfb $7e, $3f, $7f, $7f, $7f, $7f, $7f, $7e, $7f, $6f,   1, $7f    ; 5758: 7e 3f 7f... ...
    dfb $7f, $76, $1f, $7f, $7f, $79, $7f, $7f, $7f, $73, $7f, $7f    ; 5764: 7f 76 1f... ...
    dfb $0f,   0,   0,   0,   2,   1,   0,   0,   0,   0,   0,   0    ; 5770: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   8,   0,   0    ; 577c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5788: 00 00 00... ...
    dfb   0,   0,   0,   0, $40,   1,   0,   0,   8,   0,   0,   0    ; 5794: 00 00 00... ...
    dfb   0,   0,   8,   0,   0,   0,   0,   0,   0,   0,   0, $30    ; 57a0: 00 00 08... ...
    dfb $70, $0f,   0,   0,   0, $70, $3f, $3e, $7f, $7f, $7f, $7f    ; 57ac: 70 0f 00... ...
    dfb $7f, $7c, $6f, $7f,   0,   0,   0, $78, $67, $5f, $7f, $47    ; 57b8: 7f 7c 6f... ...
    dfb $7c, $78,   3,   0,   0,   0,   0,   0,   2,   0,   0,   0    ; 57c4: 7c 78 03... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 57d0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 57dc: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 57e8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 57f4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5800: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 580c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5818: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $70,   7,   0,   0    ; 5824: 00 00 00... ...
    dfb   0,   0, $78,   3,   0,   0,   0,   0,   0,   0,   0,   0    ; 5830: 00 00 78... ...
    dfb   0,   0, $1f,   0,   2,   0,   0,   2, $1f,   2,   0,   0    ; 583c: 00 00 1f... ...
    dfb   8,   0, $38,   0,   0,   0,   0,   0,   0,   0,   0,   2    ; 5848: 08 00 38... ...
    dfb   0,   0,   0,   0, $60, $7f,   3, $5f, $7b, $1f, $7e,   7    ; 5854: 00 00 00... ...
    dfb $42, $7f, $7f, $0f, $7f, $7f, $0f, $43,   0, $7a, $7c, $3f    ; 5860: 42 7f 7f... ...
    dfb $7c, $1f, $4f, $0f, $0f,   0,   0,   0,   0,   0,   0,   0    ; 586c: 7c 1f 4f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5878: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5884: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5890: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 589c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   2,   0,   0,   0,   0,   0, $78    ; 58a8: 00 00 00... ...
    dfb   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   8    ; 58b4: 01 00 00... ...
    dfb   2, $78, $20, $12,   0,   2,   0, $7c,   7,   0, $20,   0    ; 58c0: 02 78 20... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $22,   2,   0,   0, $40    ; 58cc: 00 00 00... ...
    dfb $0f, $40, $5f, $7f, $0f, $7f, $59, $3e, $0d, $7e, $7f, $3f    ; 58d8: 0f 40 5f... ...
    dfb $7e, $7f, $1f, $1e, $7f, $5f, $7c, $7f, $7f, $3f, $7e, $60    ; 58e4: 7e 7f 1f... ...
    dfb $0f,   0,   0,   0, $20,   0,   0,   0,   0,   0,   0,   0    ; 58f0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 58fc: 00 00 00... ...
    dfb   0, $7e, $7f, $77, $3b,   0,   0,   0,   0,   0,   0,   0    ; 5908: 00 7e 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $38, $78, $7f, $7f,   1    ; 5914: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $49    ; 5920: 00 00 00... ...
    dfb   0,   7,   0,   0,   0,   0,   0,   0, $6f,   1,   0,   0    ; 592c: 00 07 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40, $7f, $7f, $7f    ; 5938: 00 00 00... ...
    dfb $1f,   0, $70, $5b, $0f,   0,   0,   0,   0,   0,   0,   0    ; 5944: 1f 00 70... ...
    dfb   0,   0,   0,   4,   0,   0,   0,   0, $70, $6f, $7f, $42    ; 5950: 00 00 00... ...
    dfb $7a, $78, $0f, $7f, $39, $7c,   7,   0,   0, $7e, $3f, $38    ; 595c: 7a 78 0f... ...
    dfb $7e, $57, $7e, $7f, $7f, $1f,   3, $7f, $0f,   0,   0,   0    ; 5968: 7e 57 7e... ...
    dfb $20,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5974: 20 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $7e, $7f,   7    ; 5980: 00 00 00... ...
    dfb $3f,   0, $7c, $78, $7f, $0f,   0,   0,   0,   0, $70, $4f    ; 598c: 3f 00 7c... ...
    dfb $7f, $40, $0f, $5f, $1f, $7f,   7,   0,   0,   0,   0,   0    ; 5998: 7f 40 0f... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $49,   0,   0,   0, $78    ; 59a4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0, $40,   0,   0,   0,   0,   0,   0    ; 59b0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0, $70, $6b, $7f    ; 59bc: 00 00 00... ...
    dfb   1,   0, $38,   0,   0,   0,   0,   0,   0,   0,   0, $10    ; 59c8: 01 00 38... ...
    dfb   2,   0,   0, $78, $7b, $7f, $1f, $1f, $7e, $3f, $7c, $6b    ; 59d4: 02 00 00... ...
    dfb $63, $70, $7f, $7f, $71, $7f, $7f, $71,   0, $7e, $7f, $7f    ; 59e0: 63 70 7f... ...
    dfb $7f, $27, $7c, $7d, $0f,   0,   0,   0, $22,   0,   0,   0    ; 59ec: 7f 27 7c... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 59f8: 00 00 00... ...
    dfb $40, $0a,   0,   0,   0, $60, $1f,   0, $70,   7, $60, $7f    ; 5a04: 40 0a 00... ...
    dfb $7f, $7b, $43,   7, $78, $5f, $7f,   3, $1f, $7c, $70, $7f    ; 5a10: 7f 7b 43... ...
    dfb $1d,   0,   0,   0,   0,   0,   8,   0,   0,   0,   0,   0    ; 5a1c: 1d 00 00... ...
    dfb   0,   0,   0, $49,   0, $0f,   0, $30, $7f,   0,   0,   0    ; 5a28: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5a34: 00 00 00... ...
    dfb   0, $40, $7f,   7, $60, $73, $7f,   0,   0,   0,   0,   0    ; 5a40: 00 40 7f... ...
    dfb $10,   1,   0,   0,   0,   0,   0, $22,   0,   0,   0, $78    ; 5a4c: 10 01 00... ...
    dfb $1f, $3c, $6b, $71, $0f, $7e, $1f, $5c, $3f, $43, $7f, $7f    ; 5a58: 1f 3c 6b... ...
    dfb $47, $7f, $7f, $43, $3e, $7e, $7f, $7f, $3f, $7e, $7f, $7f    ; 5a64: 47 7f 7f... ...
    dfb $0f,   0,   0,   0, $20,   0,   0,   0,   0,   0,   0,   0    ; 5a70: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40,   0,   0,   0    ; 5a7c: 00 00 00... ...
    dfb   0,   0,   4,   2,   0, $21,   0, $42,   2, $63, $3f, $24    ; 5a88: 00 00 04... ...
    dfb $49, $13,   8,   9, $21,   4, $31,   8, $11,   0,   0,   0    ; 5a94: 49 13 08... ...
    dfb   0,   0, $20,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5aa0: 00 00 20... ...
    dfb $40, $0a,   0, $78, $2f, $7f,   0,   0,   0,   0,   0,   0    ; 5aac: 40 0a 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $7f, $7f,   7, $60    ; 5ab8: 00 00 00... ...
    dfb $7b, $1f, $71,   1,   0,   0,   0,   0, $20,   0,   0,   0    ; 5ac4: 7b 1f 71... ...
    dfb   0,   0,   0, $22,   0,   0,   0, $78, $3f,   0, $7f, $7a    ; 5ad0: 00 00 00... ...
    dfb $6f, $0f, $7e, $20, $7f,   8,   0,   0, $7f, $7f, $41, $70    ; 5adc: 6f 0f 7e... ...
    dfb $76, $73, $7f, $7f, $3f, $7e, $7f, $7f, $0f,   0,   0,   0    ; 5ae8: 76 73 7f... ...
    dfb $2a,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5af4: 2a 00 00... ...
    dfb   0,   0,   0,   0, $40, $0a,   0,   0,   0,   0, $20, $10    ; 5b00: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $20,   1,   0,   0,   0    ; 5b0c: 00 00 00... ...
    dfb   0,   0,   4,   1, $11,   0,   0,   0,   0,   0,   4,   0    ; 5b18: 00 00 04... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40, $0a,   0,   0    ; 5b24: 00 00 00... ...
    dfb $78, $5f, $7e,   0,   0,   0,   0,   0,   0, $40, $3f, $5c    ; 5b30: 78 5f 7e... ...
    dfb $7f,   0,   6, $70, $40, $43, $7b, $7f, $1d,   0,   0,   0    ; 5b3c: 7f 00 06... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $11    ; 5b48: 00 00 00... ...
    dfb   0,   0,   0, $78, $7e, $5f, $7f, $7f, $7f, $7f, $3f, $7f    ; 5b54: 00 00 00... ...
    dfb $7f, $5f, $7d, $7f, $7f, $76, $67, $7f, $7f, $79, $7f, $7f    ; 5b60: 7f 5f 7d... ...
    dfb $7f, $73, $7f, $7f, $0f,   0,   0,   0, $7e,   1,   0,   0    ; 5b6c: 7f 73 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5b78: 00 00 00... ...
    dfb $40,   7,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5b84: 40 07 00... ...
    dfb   0,   0,   0,   0,   0,   4,   0,   0, $20,   0,   0,   0    ; 5b90: 00 00 00... ...
    dfb $10,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5b9c: 10 00 00... ...
    dfb   0,   0,   0, $22, $10,   8,   0,   0,   0, $60, $7f, $7c    ; 5ba8: 00 00 00... ...
    dfb $7e, $7f, $7f, $7f, $3f, $7f, $6f, $43,   0,   0, $60, $79    ; 5bb4: 7e 7f 7f... ...
    dfb $4f, $1f,   0, $78, $7c, $61, $1f,   0,   0,   0,   0,   0    ; 5bc0: 4f 1f 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5bcc: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5bd8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5be4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5bf0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5bfc: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5c08: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5c14: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5c20: 00 00 00... ...
    dfb $40,   0,   0,   0,   0,   0, $70,   7,   0,   0,   0,   0    ; 5c2c: 40 00 00... ...
    dfb   0,   0,   0,   0,   0,   0, $3e,   0, $41,   0,   0, $47    ; 5c38: 00 00 00... ...
    dfb   7,   2,   0,   0, $0c,   0, $54,   0,   0,   0,   0,   0    ; 5c44: 07 02 00... ...
    dfb   0,   0,   0,   2,   0,   0,   0,   0, $38, $7c,   1, $5f    ; 5c50: 00 00 00... ...
    dfb   7, $60, $3f, $78, $42, $7f, $7f, $0f, $7f, $7f, $0f, $23    ; 5c5c: 07 60 3f... ...
    dfb $7e, $74, $7c, $1f, $7e, $1f, $2f, $7c,   0,   0,   0,   0    ; 5c68: 7e 74 7c... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5c74: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $3e,   0,   0,   0    ; 5c80: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5c8c: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5c98: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   2,   0,   0    ; 5ca4: 00 00 00... ...
    dfb   0,   0,   0, $70,   3,   0,   0,   0,   0,   0,   0,   0    ; 5cb0: 00 00 00... ...
    dfb   0,   0,   0,   8,   2, $60, $73, $3f,   0,   2,   0, $7c    ; 5cbc: 00 00 00... ...
    dfb $0b,   0, $40,   0,   0,   0,   0,   0,   0,   0,   0, $22    ; 5cc8: 0b 00 40... ...
    dfb   2,   0,   0,   0,   0, $60, $6f, $7b, $53, $3f, $1e, $3f    ; 5cd4: 02 00 00... ...
    dfb   9, $7e, $7f, $3f, $7c, $7f, $1f, $1c, $7f, $5f, $7c, $7f    ; 5ce0: 09 7e 7f... ...
    dfb $7f, $1f, $3f, $70, $0f,   0,   0,   0, $40,   0,   0,   0    ; 5cec: 7f 1f 3f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5cf8: 00 00 00... ...
    dfb   0,   0,   0,   0, $60, $7f, $7f, $7f, $7f, $0f,   0,   0    ; 5d04: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $7d    ; 5d10: 00 00 00... ...
    dfb $7c, $7f, $7f,   1,   0,   0,   0,   0,   0,   0,   0,   0    ; 5d1c: 7c 7f 7f... ...
    dfb   0,   0,   0, $51,   0,   0,   0,   0,   0,   0,   0,   0    ; 5d28: 00 00 00... ...
    dfb $53,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5d34: 53 01 00... ...
    dfb   0, $7f, $7f, $7f, $1f,   0, $78, $6d, $0f,   0,   0,   0    ; 5d40: 00 7f 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   2,   0,   0,   0,   0    ; 5d4c: 00 00 00... ...
    dfb $78, $77, $1f,   0, $7c, $71, $6f, $3f, $34, $3c,   0,   0    ; 5d58: 78 77 1f... ...
    dfb $78, $7f, $3f, $38, $7e, $57, $7e, $7f, $7f, $4f, $41, $7f    ; 5d64: 78 7f 3f... ...
    dfb $0f,   0,   0,   0, $20,   0,   0,   0,   0,   0,   0,   0    ; 5d70: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5d7c: 00 00 00... ...
    dfb   0, $7c, $7f,   7, $3e,   0, $7c, $71, $3f, $3f,   3,   0    ; 5d88: 00 7c 7f... ...
    dfb   0, $40, $73, $4f, $7b, $61,   7, $7f, $6f, $7f,   1,   0    ; 5d94: 00 40 73... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, $49    ; 5da0: 00 00 00... ...
    dfb   0,   0,   0, $78,   1,   0,   0,   0,   0,   0,   1,   0    ; 5dac: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5db8: 00 00 00... ...
    dfb   0, $78, $71, $7f,   0,   0,   0,   0,   0,   0,   0,   0    ; 5dc4: 00 78 71... ...
    dfb   0,   0,   0, $20,   2,   0,   0, $78, $7d, $3f, $2c, $1f    ; 5dd0: 00 00 00... ...
    dfb $7c, $3f, $78, $73, $6d, $60, $7f, $7f, $71, $7f, $7f, $71    ; 5ddc: 7c 3f 78... ...
    dfb $79, $7f, $7f, $7f, $7f, $13, $7e, $73, $0f,   0,   0,   0    ; 5de8: 79 7f 7f... ...
    dfb $22,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5df4: 22 00 00... ...
    dfb   0,   0,   0,   0, $40, $0a,   0,   0,   0, $60, $1f,   0    ; 5e00: 00 00 00... ...
    dfb $70,   7, $60, $7f, $7f, $7f, $47,   7, $7c, $4f, $7f, $43    ; 5e0c: 70 07 60... ...
    dfb $0f, $7e, $78, $7d, $1e,   0,   0,   0,   0,   0, $10,   0    ; 5e18: 0f 7e 78... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   6, $40,   0,   0, $28    ; 5e24: 00 00 00... ...
    dfb $7e,   1,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5e30: 7e 01 00... ...
    dfb   0,   0,   0,   0,   0,   0, $7e, $3f, $70, $79, $3f,   0    ; 5e3c: 00 00 00... ...
    dfb   0,   0,   0,   0, $10,   1,   0,   0,   0,   0,   0, $22    ; 5e48: 00 00 00... ...
    dfb   0,   0,   0, $78, $0f, $5c, $57, $6e, $1f, $7e, $1f, $5c    ; 5e54: 00 00 00... ...
    dfb $3f, $43, $7f, $7f, $47, $7f, $1f, $40, $7e, $7c, $7f, $7f    ; 5e60: 3f 43 7f... ...
    dfb $1f, $7f, $7f, $7f, $0f,   0,   0,   0, $20,   0,   0,   0    ; 5e6c: 1f 7f 7f... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5e78: 00 00 00... ...
    dfb $40,   0,   0,   0,   0,   0,   4,   2,   0, $42, $78, $47    ; 5e84: 40 00 00... ...
    dfb   4, $23, $21, $44, $48, $10,   8, $49, $20, $44, $28,   8    ; 5e90: 04 23 21... ...
    dfb $11,   0,   0,   0,   0,   0, $40,   0,   0,   0,   0,   0    ; 5e9c: 11 00 00... ...
    dfb   0,   0,   0,   0, $40, $0a,   0, $78, $5f, $7e,   1,   0    ; 5ea8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $7e,   3,   0,   0, $70    ; 5eb4: 00 00 00... ...
    dfb $7f, $7f,   0, $70, $7d, $6f, $40,   3,   0,   0,   0,   0    ; 5ec0: 7f 7f 00... ...
    dfb $20,   0,   0,   0,   0,   0,   0, $22,   0,   0,   0, $78    ; 5ecc: 20 00 00... ...
    dfb $5f,   1, $7e, $79, $5f, $1f, $3c, $50, $7f, $0b,   0, $78    ; 5ed8: 5f 01 7e... ...
    dfb $7f,   3,   2, $7f, $6d, $73, $7f, $7f, $3f, $7e, $7f, $7f    ; 5ee4: 7f 03 02... ...
    dfb $0f,   0,   0,   0, $18,   0,   0,   0,   0,   0,   0,   0    ; 5ef0: 0f 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0, $40, $0a,   0,   0    ; 5efc: 00 00 00... ...
    dfb   0,   0, $40, $38,   0,   0,   0,   0,   0,   0,   0, $40    ; 5f08: 00 00 40... ...
    dfb   0,   0,   0,   0,   0,   0, $78,   1, $11,   0,   0,   0    ; 5f14: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5f20: 00 00 00... ...
    dfb   0,   7,   0,   0, $70, $3f, $7c,   1, $0c,   0,   0,   0    ; 5f2c: 00 07 00... ...
    dfb   0, $60, $7f,   3,   0, $7f,   5, $78, $41, $1b, $78, $7f    ; 5f38: 00 60 7f... ...
    dfb $1e,   0,   0,   0,   0,   0,   0,   0,   2,   1,   0,   0    ; 5f44: 1e 00 00... ...
    dfb   0,   0,   0, $0e,   0,   0,   0, $38, $7f, $5f, $7f, $7f    ; 5f50: 00 00 00... ...
    dfb $7f, $7f, $3f, $7f, $7f, $3f, $7b, $7f, $7f, $6d, $78, $7f    ; 5f5c: 7f 7f 3f... ...
    dfb $7f, $79, $7f, $7f, $7f, $67, $7f, $7f, $0f,   0,   0,   0    ; 5f68: 7f 79 7f... ...
    dfb   2,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5f74: 02 00 00... ...
    dfb   0,   0,   0,   0,   0,   8,   0,   0,   0,   0,   0,   0    ; 5f80: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $40, $7f,   5,   0,   0    ; 5f8c: 00 00 00... ...
    dfb $10,   0,   0, $40, $27,   0,   0,   0,   0,   0, $40,   0    ; 5f98: 10 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0, $22,   0,   0,   0,   0    ; 5fa4: 00 00 00... ...
    dfb   0, $40, $7f, $79, $7e, $7f, $7f, $7f, $5f, $7f, $0f,   0    ; 5fb0: 00 40 7f... ...
    dfb   0, $70, $63, $79, $4f, $27, $7f, $7f, $7c, $13, $7f,   3    ; 5fbc: 00 70 63... ...
    dfb   0,   0,   0, $60, $3f,   0,   0,   0,   0,   0,   0,   0    ; 5fc8: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5fd4: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5fe0: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0    ; 5fec: 00 00 00... ...
    dfb   0,   0,   0,   0,   0,   0,   0,   0                        ; 5ff8: 00 00 00... ...
; $402c referenced 1 time by $7cc9
; $4054 referenced 1 time by $7d89
; $4084 referenced 1 time by $7c21
; $40ac referenced 1 time by $7ce1
; $40d4 referenced 1 time by $7da1
; $4100 referenced 1 time by $7e44
; $4104 referenced 1 time by $7c39
; $412c referenced 1 time by $7cf9
; $4154 referenced 1 time by $7db9
; $4184 referenced 1 time by $7c51
; $41ac referenced 1 time by $7d11
; $41d4 referenced 1 time by $7dd1
; $4200 referenced 1 time by $7e4a
; $4204 referenced 1 time by $7c69
; $422c referenced 1 time by $7d29
; $4254 referenced 1 time by $7de9
; $4284 referenced 1 time by $7c81
; $42ac referenced 1 time by $7d41
; $42d4 referenced 1 time by $7e01
; $4300 referenced 1 time by $7e50
; $4304 referenced 1 time by $7c99
; $432c referenced 1 time by $7d59
; $4354 referenced 1 time by $7e19
; $4384 referenced 1 time by $7cb1
; $43ac referenced 1 time by $7d71
; $4400 referenced 1 time by $7e56
; $442c referenced 1 time by $7ccc
; $4454 referenced 1 time by $7d8c
; $4484 referenced 1 time by $7c24
; $44ac referenced 1 time by $7ce4
; $44d4 referenced 1 time by $7da4
; $4500 referenced 1 time by $7e5c
; $4504 referenced 1 time by $7c3c
; $452c referenced 1 time by $7cfc
; $4554 referenced 1 time by $7dbc
; $4584 referenced 1 time by $7c54
; $45ac referenced 1 time by $7d14
; $45d4 referenced 1 time by $7dd4
; $4600 referenced 1 time by $7e62
; $4604 referenced 1 time by $7c6c
; $462c referenced 1 time by $7d2c
; $4654 referenced 1 time by $7dec
; $4684 referenced 1 time by $7c84
; $46ac referenced 1 time by $7d44
; $46d4 referenced 1 time by $7e04
; $4700 referenced 1 time by $7e68
; $4704 referenced 1 time by $7c9c
; $472c referenced 1 time by $7d5c
; $4754 referenced 1 time by $7e1c
; $4784 referenced 1 time by $7cb4
; $47ac referenced 1 time by $7d74
; $4800 referenced 1 time by $7e6e
; $482c referenced 1 time by $7ccf
; $4854 referenced 1 time by $7d8f
; $4884 referenced 1 time by $7c27
; $48ac referenced 1 time by $7ce7
; $48d4 referenced 1 time by $7da7
; $4900 referenced 1 time by $7e74
; $4904 referenced 1 time by $7c3f
; $492c referenced 1 time by $7cff
; $4954 referenced 1 time by $7dbf
; $4984 referenced 1 time by $7c57
; $49ac referenced 1 time by $7d17
; $49d4 referenced 1 time by $7dd7
; $4a00 referenced 1 time by $7e7a
; $4a04 referenced 1 time by $7c6f
; $4a2c referenced 1 time by $7d2f
; $4a54 referenced 1 time by $7def
; $4a84 referenced 1 time by $7c87
; $4aac referenced 1 time by $7d47
; $4ad4 referenced 1 time by $7e07
; $4b00 referenced 1 time by $7e80
; $4b04 referenced 1 time by $7c9f
; $4b2c referenced 1 time by $7d5f
; $4b54 referenced 1 time by $7e1f
; $4b84 referenced 1 time by $7cb7
; $4bac referenced 1 time by $7d77
; $4c00 referenced 1 time by $7e86
; $4c2c referenced 1 time by $7cd2
; $4c54 referenced 1 time by $7d92
; $4c84 referenced 1 time by $7c2a
; $4cac referenced 1 time by $7cea
; $4cd4 referenced 1 time by $7daa
; $4d00 referenced 1 time by $7e8c
; $4d04 referenced 1 time by $7c42
; $4d2c referenced 1 time by $7d02
; $4d54 referenced 1 time by $7dc2
; $4d84 referenced 1 time by $7c5a
; $4dac referenced 1 time by $7d1a
; $4dd4 referenced 1 time by $7dda
; $4e00 referenced 1 time by $7e92
; $4e04 referenced 1 time by $7c72
; $4e2c referenced 1 time by $7d32
; $4e54 referenced 1 time by $7df2
; $4e84 referenced 1 time by $7c8a
; $4eac referenced 1 time by $7d4a
; $4ed4 referenced 1 time by $7e0a
; $4f00 referenced 1 time by $7e98
; $4f04 referenced 1 time by $7ca2
; $4f2c referenced 1 time by $7d62
; $4f54 referenced 1 time by $7e22
; $4f84 referenced 1 time by $7cba
; $4fac referenced 1 time by $7d7a
; $5000 referenced 1 time by $7e9e
; $502c referenced 1 time by $7cd5
; $5054 referenced 1 time by $7d95
; $5084 referenced 1 time by $7c2d
; $50ac referenced 1 time by $7ced
; $50d4 referenced 1 time by $7dad
; $5100 referenced 1 time by $7ea4
; $5104 referenced 1 time by $7c45
; $512c referenced 1 time by $7d05
; $5154 referenced 1 time by $7dc5
; $5184 referenced 1 time by $7c5d
; $51ac referenced 1 time by $7d1d
; $51d4 referenced 1 time by $7ddd
; $5200 referenced 1 time by $7eaa
; $5204 referenced 1 time by $7c75
; $522c referenced 1 time by $7d35
; $5254 referenced 1 time by $7df5
; $5284 referenced 1 time by $7c8d
; $52ac referenced 1 time by $7d4d
; $52d4 referenced 1 time by $7e0d
; $5300 referenced 1 time by $7eb0
; $5304 referenced 1 time by $7ca5
; $532c referenced 1 time by $7d65
; $5354 referenced 1 time by $7e25
; $5384 referenced 1 time by $7cbd
; $53ac referenced 1 time by $7d7d
; $5400 referenced 1 time by $7eb6
; $542c referenced 1 time by $7cd8
; $5454 referenced 1 time by $7d98
; $5484 referenced 1 time by $7c30
; $54ac referenced 1 time by $7cf0
; $54d4 referenced 1 time by $7db0
; $5500 referenced 1 time by $7ebc
; $5504 referenced 1 time by $7c48
; $552c referenced 1 time by $7d08
; $5554 referenced 1 time by $7dc8
; $5584 referenced 1 time by $7c60
; $55ac referenced 1 time by $7d20
; $55d4 referenced 1 time by $7de0
; $5600 referenced 1 time by $7ec2
; $5604 referenced 1 time by $7c78
; $562c referenced 1 time by $7d38
; $5654 referenced 1 time by $7df8
; $5684 referenced 1 time by $7c90
; $56ac referenced 1 time by $7d50
; $56d4 referenced 1 time by $7e10
; $5700 referenced 1 time by $7ec8
; $5704 referenced 1 time by $7ca8
; $572c referenced 1 time by $7d68
; $5754 referenced 1 time by $7e28
; $5784 referenced 1 time by $7cc0
; $57ac referenced 1 time by $7d80
; $5800 referenced 1 time by $7ece
; $582c referenced 1 time by $7cdb
; $5854 referenced 1 time by $7d9b
; $5884 referenced 1 time by $7c33
; $58ac referenced 1 time by $7cf3
; $58d4 referenced 1 time by $7db3
; $5900 referenced 1 time by $7ed4
; $5904 referenced 1 time by $7c4b
; $592c referenced 1 time by $7d0b
; $5954 referenced 1 time by $7dcb
; $5984 referenced 1 time by $7c63
; $59ac referenced 1 time by $7d23
; $59d4 referenced 1 time by $7de3
; $5a00 referenced 1 time by $7eda
; $5a04 referenced 1 time by $7c7b
; $5a2c referenced 1 time by $7d3b
; $5a54 referenced 1 time by $7dfb
; $5a84 referenced 1 time by $7c93
; $5aac referenced 1 time by $7d53
; $5ad4 referenced 1 time by $7e13
; $5b00 referenced 1 time by $7ee0
; $5b04 referenced 1 time by $7cab
; $5b2c referenced 1 time by $7d6b
; $5b54 referenced 1 time by $7e2b
; $5b84 referenced 1 time by $7cc3
; $5bac referenced 1 time by $7d83
; $5c00 referenced 1 time by $7ee6
; $5c2c referenced 1 time by $7cde
; $5c54 referenced 1 time by $7d9e
; $5c84 referenced 1 time by $7c36
; $5cac referenced 1 time by $7cf6
; $5cd4 referenced 1 time by $7db6
; $5d00 referenced 1 time by $7eec
; $5d04 referenced 1 time by $7c4e
; $5d2c referenced 1 time by $7d0e
; $5d54 referenced 1 time by $7dce
; $5d84 referenced 1 time by $7c66
; $5dac referenced 1 time by $7d26
; $5dd4 referenced 1 time by $7de6
; $5e00 referenced 1 time by $7ef2
; $5e04 referenced 1 time by $7c7e
; $5e2c referenced 1 time by $7d3e
; $5e54 referenced 1 time by $7dfe
; $5e84 referenced 1 time by $7c96
; $5eac referenced 1 time by $7d56
; $5ed4 referenced 1 time by $7e16
; $5f00 referenced 1 time by $7ef8
; $5f04 referenced 1 time by $7cae
; $5f2c referenced 1 time by $7d6e
; $5f54 referenced 1 time by $7e2e
; $5f84 referenced 1 time by $7cc6
; $5fac referenced 1 time by $7d86

    jmp main                                                          ; 6000: 4c 3f 86    ...

; $6003 referenced 11 times by $61e5, $6203, $6255, $62a0, $6dab, $6e32, $6e4a, $6e5e, $6e70, $6e87, $7156
serviceAudio
    ; On Entry:
    ;     audioExplFrame, audioFrame, audioMask, Bit1Mask, Bit4Mask, Bit5Mask,
    ;     Bit6Mask, Bit7Mask and Bit8432Mask are inputs
    lda audioMask                                                     ; 6003: a5 96       %.
    and audioFrame                                                    ; 6005: 25 97       ..
    bne c600a                                                         ; 6007: d0 01       P.
    rts                                                               ; 6009: 60          .

; $600a referenced 1 time by $6007
c600a
    bit Bit7Mask                                                      ; 600a: 24 72       ..
    bne c6037                                                         ; 600c: d0 29       P.
    bit Bit6Mask                                                      ; 600e: 24 71       ..
    bne c603e                                                         ; 6010: d0 2c       P.
    bit Bit5Mask                                                      ; 6012: 24 70       ..
    bne c601f                                                         ; 6014: d0 09       P.
    bit Bit8432Mask                                                   ; 6016: 24 77       ..
    bne c6045                                                         ; 6018: d0 2b       P.
    bit Bit1Mask                                                      ; 601a: 24 6c       ..
    bne c6062                                                         ; 601c: d0 44       P.
    rts                                                               ; 601e: 60          .

; $601f referenced 1 time by $6014
c601f
    ldy audioExplFrame                                                ; 601f: a4 98       $.
    lda ladac,y                                                       ; 6021: b9 ac ad    9,-
    tax                                                               ; 6024: aa          *
    ldy #6                                                            ; 6025: a0 06        .
    jsr playNote                                                      ; 6027: 20 69 60    ...
    inc audioExplFrame                                                ; 602a: e6 98       f.
    lda audioExplFrame                                                ; 602c: a5 98       %.
    cmp #3                                                            ; 602e: c9 03       I.
    bcc return_1                                                      ; 6030: 90 04       ..
    lda #2                                                            ; 6032: a9 02       ).
    sta audioFrame                                                    ; 6034: 85 97       ..
; $6036 referenced 1 time by $6030
return_1
    rts                                                               ; 6036: 60          .

; $6037 referenced 1 time by $600c
c6037
    ldy #$30                                                          ; 6037: a0 30        .
    ldx #$10                                                          ; 6039: a2 10       ".
    jmp playNote                                                      ; 603b: 4c 69 60    ...

; $603e referenced 1 time by $6010
c603e
    ldy #$20                                                          ; 603e: a0 20        .
    ldx #$10                                                          ; 6040: a2 10       ".
    jmp playNote                                                      ; 6042: 4c 69 60    ...

; $6045 referenced 1 time by $6018
c6045
    bit Bit4Mask                                                      ; 6045: 24 6f       ..
    beq c6050                                                         ; 6047: f0 07       p.
    ldy #$25                                                          ; 6049: a0 25        .
    ldx #8                                                            ; 604b: a2 08       ".
    jmp playNote                                                      ; 604d: 4c 69 60    ...

; $6050 referenced 1 time by $6047
c6050
    bit Bit3Mask                                                      ; 6050: 24 6e       ..
    beq c605b                                                         ; 6052: f0 07       p.
    ldy #$35                                                          ; 6054: a0 35        .
    ldx #8                                                            ; 6056: a2 08       ".
    jmp playNote                                                      ; 6058: 4c 69 60    ...

; $605b referenced 1 time by $6052
c605b
    ldy #$30                                                          ; 605b: a0 30        .
    ldx #8                                                            ; 605d: a2 08       ".
    jmp playNote                                                      ; 605f: 4c 69 60    ...

; $6062 referenced 1 time by $601c
c6062
    ldy #$40                                                          ; 6062: a0 40        .
    ldx #8                                                            ; 6064: a2 08       ".
    jmp playNote                                                      ; 6066: 4c 69 60    ...

; $6069 referenced 8 times by $6027, $603b, $6042, $604d, $6058, $605f, $6066, $64b7
playNote
    ; On Entry:
    ;     X and Y are inputs
    ;     audioFrame is an input
    sty tempBlock+21                                                  ; 6069: 84 6b       ..
; $606b referenced 1 time by $6078
loop_c606b
    lda SPKR                                                          ; 606b: ad 30 c0    -.@ ; Click the speaker
    ldy tempBlock+21                                                  ; 606e: a4 6b       $.
    ; Wait for 13*Y-1 cycles
; $6070 referenced 1 time by $6075
loop_c6070
    nop                                                               ; 6070: ea          j
    nop                                                               ; 6071: ea          j
    nop                                                               ; 6072: ea          j
    nop                                                               ; 6073: ea          j
    dey                                                               ; 6074: 88          .
    bne loop_c6070                                                    ; 6075: d0 f9       Py
    dex                                                               ; 6077: ca          J
    bne loop_c606b                                                    ; 6078: d0 f1       Pq
    lda #$10                                                          ; 607a: a9 10       ).
    and audioFrame                                                    ; 607c: 25 97       ..
    ora #2                                                            ; 607e: 09 02       ..
    sta audioFrame                                                    ; 6080: 85 97       ..
    rts                                                               ; 6082: 60          .

; $6083 referenced 3 times by $60da, $61b2, $626f
inputReadJoystick
    ldx #0                                                            ; 6083: a2 00       ".
    ldy #0                                                            ; 6085: a0 00        .
    lda PTRIG                                                         ; 6087: ad 70 c0    -.@ ; Start the paddles' timers
; $608a referenced 1 time by $6099
loop_c608a
    lda PADDL0                                                        ; 608a: ad 64 c0    -.@ ; Test paddle 0's timer (bit 7 set until it runs out)
    bpl c6093                                                         ; 608d: 10 04       ..
; $608f referenced 1 time by $609f
loop_c608f
    inx                                                               ; 608f: e8          h
    bne c6093                                                         ; 6090: d0 01       P.
    dex                                                               ; 6092: ca          J   ; X=$ff
; $6093 referenced 2 times by $608d, $6090
c6093
    lda PADDL1                                                        ; 6093: ad 65 c0    -.@ ; Test paddle 1's timer (bit 7 set until it runs out)
    bpl c609c                                                         ; 6096: 10 04       ..
    iny                                                               ; 6098: c8          H
    bne loop_c608a                                                    ; 6099: d0 ef       Po
    dey                                                               ; 609b: 88          .   ; Y=$ff
; $609c referenced 1 time by $6096
c609c
    lda PADDL0                                                        ; 609c: ad 64 c0    -.@ ; Test paddle 0's timer (bit 7 set until it runs out)
    bmi loop_c608f                                                    ; 609f: 30 ee       .n
    lda #$ff                                                          ; 60a1: a9 ff       ).
    cpx #$20                                                          ; 60a3: e0 20       `.
    bcs c60ab                                                         ; 60a5: b0 04       0.
    eor #2                                                            ; 60a7: 49 02       ..  ; A=$fd
    bne c60b1                                                         ; 60a9: d0 06       P.  ; ALWAYS branch

; $60ab referenced 1 time by $60a5
c60ab
    cpx #$60                                                          ; 60ab: e0 60       `.
    bcc c60b1                                                         ; 60ad: 90 02       ..
    eor #1                                                            ; 60af: 49 01       ..  ; A=$fe
; $60b1 referenced 2 times by $60a9, $60ad
c60b1
    cpy #$20                                                          ; 60b1: c0 20       @.
    bcs c60b9                                                         ; 60b3: b0 04       0.
    eor #8                                                            ; 60b5: 49 08       ..
    bne c60bf                                                         ; 60b7: d0 06       P.  ; ALWAYS branch

; $60b9 referenced 1 time by $60b3
c60b9
    cpy #$60                                                          ; 60b9: c0 60       @.
    bcc c60bf                                                         ; 60bb: 90 02       ..
    eor #4                                                            ; 60bd: 49 04       ..
; $60bf referenced 2 times by $60b7, $60bb
c60bf
    ldx BUTN0                                                         ; 60bf: ae 61 c0    ..@ ; Test button 0 (bit 7 set if it's pressed)
    cpx #$80                                                          ; 60c2: e0 80       `.
    bcc c60c8                                                         ; 60c4: 90 02       ..
    eor #$40                                                          ; 60c6: 49 40       ..
; $60c8 referenced 1 time by $60c4
c60c8
    ldx BUTN1                                                         ; 60c8: ae 62 c0    ..@ ; Test button 1 (bit 7 set if it's pressed)
    cpx #$80                                                          ; 60cb: e0 80       `.
    bcc c60d1                                                         ; 60cd: 90 02       ..
    eor #$80                                                          ; 60cf: 49 80       ..
; $60d1 referenced 1 time by $60cd
c60d1
    sta tempBlock+21                                                  ; 60d1: 85 6b       ..
    rts                                                               ; 60d3: 60          .

; $60d4 referenced 1 time by $7115
inputGame
    ; On Entry:
    ;     audioFrame, Bit1Mask, Bit2Mask, Bit3Mask, Bit4Mask, Bit7Mask, Bit8Mask,
    ;     bulletIndex, fireCoolDown, lastInput, playerShipX and playerShipY are inputs
    lda fireCoolDown                                                  ; 60d4: a5 94       %.
    beq c60da                                                         ; 60d6: f0 02       p.
    dec fireCoolDown                                                  ; 60d8: c6 94       F.
; $60da referenced 1 time by $60d6
c60da
    jsr inputReadJoystick                                             ; 60da: 20 83 60    ...
    sta tempBlock+1                                                   ; 60dd: 85 57       ..
    eor #$ff                                                          ; 60df: 49 ff       ..
    sta tempBlock+2                                                   ; 60e1: 85 58       ..
    lda tempBlock+1                                                   ; 60e3: a5 57       %.
    bit Bit4Mask                                                      ; 60e5: 24 6f       ..
    bne c60f6                                                         ; 60e7: d0 0d       P.
    lda playerShipY                                                   ; 60e9: a5 7d       %.
    sec                                                               ; 60eb: 38          .
    sbc #3                                                            ; 60ec: e9 03       i.
    cmp #$14                                                          ; 60ee: c9 14       I.
    bcc c6105                                                         ; 60f0: 90 13       ..
    sta playerShipY                                                   ; 60f2: 85 7d       ..
    bcs c6105                                                         ; 60f4: b0 0f       0.  ; ALWAYS branch

; $60f6 referenced 1 time by $60e7
c60f6
    bit Bit3Mask                                                      ; 60f6: 24 6e       ..
    bne c6107                                                         ; 60f8: d0 0d       P.
    lda playerShipY                                                   ; 60fa: a5 7d       %.
    clc                                                               ; 60fc: 18          .
    adc #3                                                            ; 60fd: 69 03       ..
    cmp #$b4 ; '4'                                                    ; 60ff: c9 b4       I4
    bcs c612d                                                         ; 6101: b0 2a       0.
    sta playerShipY                                                   ; 6103: 85 7d       ..
; $6105 referenced 2 times by $60f0, $60f4
c6105
    lda tempBlock+1                                                   ; 6105: a5 57       %.
; $6107 referenced 1 time by $60f8
c6107
    bit Bit2Mask                                                      ; 6107: 24 6d       ..
    bne c611a                                                         ; 6109: d0 0f       P.
    ldx playerShipX                                                   ; 610b: a6 7c       &.
    dex                                                               ; 610d: ca          J
    bmi c612d                                                         ; 610e: 30 1d       ..
    stx playerShipX                                                   ; 6110: 86 7c       ..
    lda audioFrame                                                    ; 6112: a5 97       %.
    ora #4                                                            ; 6114: 09 04       ..
    sta audioFrame                                                    ; 6116: 85 97       ..
    bne c612d                                                         ; 6118: d0 13       P.  ; ALWAYS branch

; $611a referenced 1 time by $6109
c611a
    bit Bit1Mask                                                      ; 611a: 24 6c       ..
    bne c612f                                                         ; 611c: d0 11       P.
    ldx playerShipX                                                   ; 611e: a6 7c       &.
    inx                                                               ; 6120: e8          h
    cpx #$25                                                          ; 6121: e0 25       `.
    bcs c612d                                                         ; 6123: b0 08       0.
    stx playerShipX                                                   ; 6125: 86 7c       ..
    lda audioFrame                                                    ; 6127: a5 97       %.
    ora #8                                                            ; 6129: 09 08       ..
    sta audioFrame                                                    ; 612b: 85 97       ..
; $612d referenced 4 times by $6101, $610e, $6118, $6123
c612d
    lda tempBlock+1                                                   ; 612d: a5 57       %.
; $612f referenced 1 time by $611c
c612f
    bit Bit8Mask                                                      ; 612f: 24 73       ..
    bne c6169                                                         ; 6131: d0 36       P.
    lda lastInput                                                     ; 6133: a5 92       %.
    and tempBlock+2                                                   ; 6135: 25 58       ..
    and Bit8Mask                                                      ; 6137: 25 73       ..
    beq c6167                                                         ; 6139: f0 2c       p.
    lda playerShipY                                                   ; 613b: a5 7d       %.
    cmp #$ad ; '-'                                                    ; 613d: c9 ad       I-
    bcs c6167                                                         ; 613f: b0 26       0.
    ldx #1                                                            ; 6141: a2 01       ".
    ; Search 2 bytes from lb31e for 0
; $6143 referenced 1 time by $6149
loop_c6143
    lda lb31e,x                                                       ; 6143: bd 1e b3    =.3
    beq c614d                                                         ; 6146: f0 05       p.
    dex                                                               ; 6148: ca          J
    bpl loop_c6143                                                    ; 6149: 10 f8       .x
    bmi c6167                                                         ; 614b: 30 1a       ..  ; ALWAYS branch

; $614d referenced 1 time by $6146
c614d
    ; Set lb31e,X:lb31c,X to playerShipX + $0602 (16 bits)
    lda playerShipX                                                   ; 614d: a5 7c       %.
    clc                                                               ; 614f: 18          .   ; Redundant instruction?
    adc #2                                                            ; 6150: 69 02       ..
    sta lb31c,x                                                       ; 6152: 9d 1c b3    ..3
    lda playerShipY                                                   ; 6155: a5 7d       %.
    adc #6                                                            ; 6157: 69 06       ..
    sta lb31e,x                                                       ; 6159: 9d 1e b3    ..3
    lda #6                                                            ; 615c: a9 06       ).
    sta lb320,x                                                       ; 615e: 9d 20 b3    ..3
    lda audioFrame                                                    ; 6161: a5 97       %.
    ora #$40                                                          ; 6163: 09 40       ..
    sta audioFrame                                                    ; 6165: 85 97       ..
; $6167 referenced 3 times by $6139, $613f, $614b
c6167
    lda tempBlock+1                                                   ; 6167: a5 57       %.
; $6169 referenced 1 time by $6131
c6169
    bit Bit7Mask                                                      ; 6169: 24 72       ..
    bne c6195                                                         ; 616b: d0 28       P.
    lda fireCoolDown                                                  ; 616d: a5 94       %.
    bne c6195                                                         ; 616f: d0 24       P.
    lda lastInput                                                     ; 6171: a5 92       %.
    and tempBlock+2                                                   ; 6173: 25 58       ..
    and Bit7Mask                                                      ; 6175: 25 72       ..
    beq c6195                                                         ; 6177: f0 1c       p.
    lda playerShipX                                                   ; 6179: a5 7c       %.
    lsr                                                               ; 617b: 4a          .
    lda playerShipX                                                   ; 617c: a5 7c       %.
    adc #4                                                            ; 617e: 69 04       ..
    adc bulletIndex                                                   ; 6180: 65 88       ..
    tax                                                               ; 6182: aa          *
    lda playerShipY                                                   ; 6183: a5 7d       %.
    sec                                                               ; 6185: 38          .
    sbc #4                                                            ; 6186: e9 04       i.
    sta lb722,x                                                       ; 6188: 9d 22 b7    ..7
    lda #3                                                            ; 618b: a9 03       ).
    sta fireCoolDown                                                  ; 618d: 85 94       ..
    lda audioFrame                                                    ; 618f: a5 97       %.
    ora #$20                                                          ; 6191: 09 20       ..
    sta audioFrame                                                    ; 6193: 85 97       ..
; $6195 referenced 3 times by $616b, $616f, $6177
c6195
    lda tempBlock+1                                                   ; 6195: a5 57       %.
    sta lastInput                                                     ; 6197: 85 92       ..
    lda KBD                                                           ; 6199: ad 00 c0    -.@ ; Test for a key (bit 7 set if one has been pressed)
    bit KBDSTRB                                                       ; 619c: 2c 10 c0    ..@ ; Clear the keyboard strobe
    clc                                                               ; 619f: 18          .
    rts                                                               ; 61a0: 60          .

; $61a1 referenced 1 time by $6dfd
inputEdit
    ; On Entry:
    ;     audioExplFrame, audioMask, Bit12Mask, Bit1Mask, Bit2Mask, Bit3Mask, Bit4Mask,
    ;     Bit5Mask, Bit6Mask, Bit7Mask, Bit8432Mask, Bit8Mask, bufferDraw,
    ;     bufferInsert, dangerTickCount, dangerTickIdx, gameMode, lastInput,
    ;     monsterCnt, playerShipX, playerShipY, tempBlock+12, tempBlock+16,
    ;     terrainOrigin, zVramH, zWorldPtr and zWorldPtr+1 are inputs
    lda KBD                                                           ; 61a1: ad 00 c0    -.@ ; Test for a key (bit 7 set if one has been pressed)
    bit Bit8Mask                                                      ; 61a4: 24 73       ..
    beq c61af                                                         ; 61a6: f0 07       p.
    bit KBDSTRB                                                       ; 61a8: 2c 10 c0    ..@ ; Clear the keyboard strobe
    and #$7f                                                          ; 61ab: 29 7f       ..
    bne c61b1                                                         ; 61ad: d0 02       P.
; $61af referenced 1 time by $61a6
c61af
    lda #0                                                            ; 61af: a9 00       ).
; $61b1 referenced 1 time by $61ad
c61b1
    pha                                                               ; 61b1: 48          .
    jsr inputReadJoystick                                             ; 61b2: 20 83 60    ...
    sta tempBlock+17                                                  ; 61b5: 85 67       ..
    pla                                                               ; 61b7: 68          .
    pha                                                               ; 61b8: 48          .
    cmp #$20                                                          ; 61b9: c9 20       I.
    bne c61c5                                                         ; 61bb: d0 08       P.
    lda tempBlock+17                                                  ; 61bd: a5 67       %.
    eor #$20                                                          ; 61bf: 49 20       ..
    sta tempBlock+17                                                  ; 61c1: 85 67       ..
    pla                                                               ; 61c3: 68          .
    pha                                                               ; 61c4: 48          .
; $61c5 referenced 1 time by $61bb
c61c5
    cmp #$42                                                          ; 61c5: c9 42       I.
    bne c61cf                                                         ; 61c7: d0 06       P.
    lda tempBlock+17                                                  ; 61c9: a5 67       %.
    eor #$10                                                          ; 61cb: 49 10       ..
    sta tempBlock+17                                                  ; 61cd: 85 67       ..
; $61cf referenced 1 time by $61c7
c61cf
    lda tempBlock+17                                                  ; 61cf: a5 67       %.
    eor #$ff                                                          ; 61d1: 49 ff       ..
    sta tempBlock+18                                                  ; 61d3: 85 68       ..
    bit Bit6Mask                                                      ; 61d5: 24 71       ..
    bne c61dd                                                         ; 61d7: d0 04       P.
    and lastInput                                                     ; 61d9: 25 92       ..
    sta tempBlock+18                                                  ; 61db: 85 68       ..
; $61dd referenced 1 time by $61d7
c61dd
    bit Bit7Mask                                                      ; 61dd: 24 72       ..
    beq c61fb                                                         ; 61df: f0 1a       p.
    lda #1                                                            ; 61e1: a9 01       ).
    sta audioFrame                                                    ; 61e3: 85 97       ..
    jsr serviceAudio                                                  ; 61e5: 20 03 60    ...
    lda tempBlock+16                                                  ; 61e8: a5 66       %.
    bne c61f6                                                         ; 61ea: d0 0a       P.
    ora #1                                                            ; 61ec: 09 01       ..  ; A=1
    sta tempBlock+18                                                  ; 61ee: 85 68       ..
    jsr editSetTerrainBottom                                          ; 61f0: 20 c6 6f    .F.
    jmp c61f9                                                         ; 61f3: 4c f9 61    .y.

; $61f6 referenced 1 time by $61ea
c61f6
    jsr editSetRadar                                                  ; 61f6: 20 79 70    ...
; $61f9 referenced 1 time by $61f3
c61f9
    lda tempBlock+18                                                  ; 61f9: a5 68       %.
; $61fb referenced 1 time by $61df
c61fb
    bit Bit8Mask                                                      ; 61fb: 24 73       ..
    beq c6219                                                         ; 61fd: f0 1a       p.
    lda #1                                                            ; 61ff: a9 01       ).
    sta audioFrame                                                    ; 6201: 85 97       ..
    jsr serviceAudio                                                  ; 6203: 20 03 60    ...
    lda tempBlock+16                                                  ; 6206: a5 66       %.
    bne c6214                                                         ; 6208: d0 0a       P.
    ora #1                                                            ; 620a: 09 01       ..  ; A=1
    sta tempBlock+18                                                  ; 620c: 85 68       ..
    jsr editSetTerrainTop                                             ; 620e: 20 0e 70    ...
    jmp c6217                                                         ; 6211: 4c 17 62    ...

; $6214 referenced 1 time by $6208
c6214
    jsr editSetMissile                                                ; 6214: 20 9a 70    ...
; $6217 referenced 1 time by $6211
c6217
    lda tempBlock+18                                                  ; 6217: a5 68       %.
; $6219 referenced 1 time by $61fd
c6219
    bit Bit4Mask                                                      ; 6219: 24 6f       ..
    beq c6228                                                         ; 621b: f0 0b       p.
    ldx playerShipY                                                   ; 621d: a6 7d       &.
    cpx #9                                                            ; 621f: e0 09       `.
    bcc c6226                                                         ; 6221: 90 03       ..
    dex                                                               ; 6223: ca          J
    stx playerShipY                                                   ; 6224: 86 7d       ..
; $6226 referenced 1 time by $6221
c6226
    lda tempBlock+18                                                  ; 6226: a5 68       %.
; $6228 referenced 1 time by $621b
c6228
    bit Bit3Mask                                                      ; 6228: 24 6e       ..
    beq c6237                                                         ; 622a: f0 0b       p.
    ldx playerShipY                                                   ; 622c: a6 7d       &.
    cpx #$b3 ; '3'                                                    ; 622e: e0 b3       `3
    bcs c6235                                                         ; 6230: b0 03       0.
    inx                                                               ; 6232: e8          h
    stx playerShipY                                                   ; 6233: 86 7d       ..
; $6235 referenced 1 time by $6230
c6235
    lda tempBlock+18                                                  ; 6235: a5 68       %.
; $6237 referenced 1 time by $622a
c6237
    bit Bit2Mask                                                      ; 6237: 24 6d       ..
    beq c6240                                                         ; 6239: f0 05       p.
    jsr editGameWorldLeft                                             ; 623b: 20 c0 6e    .@.
    lda tempBlock+18                                                  ; 623e: a5 68       %.
; $6240 referenced 1 time by $6239
c6240
    bit Bit1Mask                                                      ; 6240: 24 6c       ..
    beq c6247                                                         ; 6242: f0 03       p.
    jsr editGameWorldRight                                            ; 6244: 20 94 6e    ...
; $6247 referenced 1 time by $6242
c6247
    lda tempBlock+17                                                  ; 6247: a5 67       %.
    eor #$ff                                                          ; 6249: 49 ff       ..
    and lastInput                                                     ; 624b: 25 92       ..
    bit Bit5Mask                                                      ; 624d: 24 70       ..
    beq c6261                                                         ; 624f: f0 10       p.
    lda #1                                                            ; 6251: a9 01       ).
    sta audioFrame                                                    ; 6253: 85 97       ..
    jsr serviceAudio                                                  ; 6255: 20 03 60    ...
    lda tempBlock+16                                                  ; 6258: a5 66       %.
    eor #1                                                            ; 625a: 49 01       ..
    sta tempBlock+16                                                  ; 625c: 85 66       ..
    jsr uiShowEditLabels                                              ; 625e: 20 30 6a    ...
; $6261 referenced 1 time by $624f
c6261
    lda tempBlock+17                                                  ; 6261: a5 67       %.
    sta lastInput                                                     ; 6263: 85 92       ..
    pla                                                               ; 6265: 68          .
    clc                                                               ; 6266: 18          .
    rts                                                               ; 6267: 60          .

; $6268 referenced 8 times by $637b, $64c4, $670d, $687a, $6939, $6d8e, $762b, $8642
inputCheckForInput
    ; On Entry:
    ;     audioExplFrame, audioMask, Bit1Mask, Bit3Mask, Bit4Mask, Bit5Mask, Bit6Mask,
    ;     Bit7Mask, Bit8432Mask, Bit8Mask and lastInput are inputs
    lda KBD                                                           ; 6268: ad 00 c0    -.@ ; Test for a key (bit 7 set if one has been pressed)
    bit Bit8Mask                                                      ; 626b: 24 73       ..
    bne c6297                                                         ; 626d: d0 28       P.
    jsr inputReadJoystick                                             ; 626f: 20 83 60    ...
    sta tempBlock+20                                                  ; 6272: 85 6a       ..
    eor #$ff                                                          ; 6274: 49 ff       ..
    and lastInput                                                     ; 6276: 25 92       ..
    pha                                                               ; 6278: 48          .
    lda tempBlock+20                                                  ; 6279: a5 6a       %.
    sta lastInput                                                     ; 627b: 85 92       ..
    pla                                                               ; 627d: 68          .
    beq c6297                                                         ; 627e: f0 17       p.
    bit Bit7Mask                                                      ; 6280: 24 72       ..
    beq c6288                                                         ; 6282: f0 04       p.
    lda #1                                                            ; 6284: a9 01       ).
    bne c628e                                                         ; 6286: d0 06       P.  ; ALWAYS branch

; $6288 referenced 1 time by $6282
c6288
    bit Bit8Mask                                                      ; 6288: 24 73       ..
    beq c628e                                                         ; 628a: f0 02       p.
    lda #2                                                            ; 628c: a9 02       ).
; $628e referenced 2 times by $6286, $628a
c628e
    ldx #1                                                            ; 628e: a2 01       ".
; $6290 referenced 1 time by $6294
loop_c6290
    lsr                                                               ; 6290: 4a          .
    bcs c6296                                                         ; 6291: b0 03       0.
    inx                                                               ; 6293: e8          h
    bne loop_c6290                                                    ; 6294: d0 fa       Pz
; $6296 referenced 1 time by $6291
c6296
    txa                                                               ; 6296: 8a          .
; $6297 referenced 2 times by $626d, $627e
c6297
    and #$7f                                                          ; 6297: 29 7f       ..
    beq return_2                                                      ; 6299: f0 09       p.
    pha                                                               ; 629b: 48          .
    lda #1                                                            ; 629c: a9 01       ).
    sta audioFrame                                                    ; 629e: 85 97       ..
    jsr serviceAudio                                                  ; 62a0: 20 03 60    ...
    pla                                                               ; 62a3: 68          .
; $62a4 referenced 1 time by $6299
return_2
    rts                                                               ; 62a4: 60          .

; $62a5 referenced 1 time by $864d
uiTitleScreen
    ; On Entry:
    ;     zVramH is an input
    lda #0                                                            ; 62a5: a9 00       ).
    bit KBDSTRB                                                       ; 62a7: 2c 10 c0    ..@ ; Clear the keyboard strobe
    sta lastInput                                                     ; 62aa: 85 92       ..
    jsr drawClearScreen                                               ; 62ac: 20 38 7e    ...
    jsr uiWriteName                                                   ; 62af: 20 29 64    ...
    jsr uiShowHighScores                                              ; 62b2: 20 97 63    ...
    jsr drawPresent                                                   ; 62b5: 20 e7 79    .g.
    jsr uiShowHighScores                                              ; 62b8: 20 97 63    ...
; $62bb referenced 1 time by $6390
c62bb
    lda #0                                                            ; 62bb: a9 00       ).
    bit KBDSTRB                                                       ; 62bd: 2c 10 c0    ..@ ; Clear the keyboard strobe
    sta lastInput                                                     ; 62c0: 85 92       ..
    sta tempBlock+17                                                  ; 62c2: 85 67       ..
    sta tempBlock+19                                                  ; 62c4: 85 69       ..
; $62c6 referenced 1 time by $6393
c62c6
    lda #8                                                            ; 62c6: a9 08       ).
    sta tempBlock+18                                                  ; 62c8: 85 68       ..
    lda tempBlock+19                                                  ; 62ca: a5 69       %.
    bne c62f6                                                         ; 62cc: d0 28       P.
    lda #$ed ; 'm'                                                    ; 62ce: a9 ed       )m
    sta tempBlock+1                                                   ; 62d0: 85 57       ..
    lda #$86                                                          ; 62d2: a9 86       ).
    sta tempBlock+2                                                   ; 62d4: 85 58       ..
    lda #0                                                            ; 62d6: a9 00       ).
    sta tempBlock+10                                                  ; 62d8: 85 60       ..
    lda #$a8 ; '('                                                    ; 62da: a9 a8       )(
    sta tempBlock+11                                                  ; 62dc: 85 61       ..
    jsr textOut                                                       ; 62de: 20 3f 84    ...
    lda #$0e                                                          ; 62e1: a9 0e       ).
    sta tempBlock+1                                                   ; 62e3: 85 57       ..
    lda #$87                                                          ; 62e5: a9 87       ).
    sta tempBlock+2                                                   ; 62e7: 85 58       ..
    lda #0                                                            ; 62e9: a9 00       ).
    sta tempBlock+10                                                  ; 62eb: 85 60       ..
    lda #$b0 ; '0'                                                    ; 62ed: a9 b0       )0
    sta tempBlock+11                                                  ; 62ef: 85 61       ..
    jsr textOut                                                       ; 62f1: 20 3f 84    ...
    lda tempBlock+19                                                  ; 62f4: a5 69       %.
; $62f6 referenced 1 time by $62cc
c62f6
    cmp #1                                                            ; 62f6: c9 01       I.
    bne c6322                                                         ; 62f8: d0 28       P.
    lda #$2f                                                          ; 62fa: a9 2f       ).
    sta tempBlock+1                                                   ; 62fc: 85 57       ..
    lda #$87                                                          ; 62fe: a9 87       ).
    sta tempBlock+2                                                   ; 6300: 85 58       ..
    lda #0                                                            ; 6302: a9 00       ).
    sta tempBlock+10                                                  ; 6304: 85 60       ..
    lda #$a8 ; '('                                                    ; 6306: a9 a8       )(
    sta tempBlock+11                                                  ; 6308: 85 61       ..
    jsr textOut                                                       ; 630a: 20 3f 84    ...
    lda #$50                                                          ; 630d: a9 50       ).
    sta tempBlock+1                                                   ; 630f: 85 57       ..
    lda #$87                                                          ; 6311: a9 87       ).
    sta tempBlock+2                                                   ; 6313: 85 58       ..
    lda #0                                                            ; 6315: a9 00       ).
    sta tempBlock+10                                                  ; 6317: 85 60       ..
    lda #$b0 ; '0'                                                    ; 6319: a9 b0       )0
    sta tempBlock+11                                                  ; 631b: 85 61       ..
    jsr textOut                                                       ; 631d: 20 3f 84    ...
    lda tempBlock+19                                                  ; 6320: a5 69       %.
; $6322 referenced 1 time by $62f8
c6322
    cmp #2                                                            ; 6322: c9 02       I.
    bne c634e                                                         ; 6324: d0 28       P.
    lda #$71                                                          ; 6326: a9 71       ).
    sta tempBlock+1                                                   ; 6328: 85 57       ..
    lda #$87                                                          ; 632a: a9 87       ).
    sta tempBlock+2                                                   ; 632c: 85 58       ..
    lda #0                                                            ; 632e: a9 00       ).
    sta tempBlock+10                                                  ; 6330: 85 60       ..
    lda #$a8 ; '('                                                    ; 6332: a9 a8       )(
    sta tempBlock+11                                                  ; 6334: 85 61       ..
    jsr textOut                                                       ; 6336: 20 3f 84    ...
    lda #$92                                                          ; 6339: a9 92       ).
    sta tempBlock+1                                                   ; 633b: 85 57       ..
    lda #$87                                                          ; 633d: a9 87       ).
    sta tempBlock+2                                                   ; 633f: 85 58       ..
    lda #0                                                            ; 6341: a9 00       ).
    sta tempBlock+10                                                  ; 6343: 85 60       ..
    lda #$b0 ; '0'                                                    ; 6345: a9 b0       )0
    sta tempBlock+11                                                  ; 6347: 85 61       ..
    jsr textOut                                                       ; 6349: 20 3f 84    ...
    lda tempBlock+19                                                  ; 634c: a5 69       %.
; $634e referenced 1 time by $6324
c634e
    cmp #3                                                            ; 634e: c9 03       I.
    bne c6378                                                         ; 6350: d0 26       P.
    lda #$b3 ; '3'                                                    ; 6352: a9 b3       )3
    sta tempBlock+1                                                   ; 6354: 85 57       ..
    lda #$87                                                          ; 6356: a9 87       ).
    sta tempBlock+2                                                   ; 6358: 85 58       ..
    lda #0                                                            ; 635a: a9 00       ).
    sta tempBlock+10                                                  ; 635c: 85 60       ..
    lda #$a8 ; '('                                                    ; 635e: a9 a8       )(
    sta tempBlock+11                                                  ; 6360: 85 61       ..
    jsr textOut                                                       ; 6362: 20 3f 84    ...
    lda #$d4 ; 'T'                                                    ; 6365: a9 d4       )T
    sta tempBlock+1                                                   ; 6367: 85 57       ..
    lda #$87                                                          ; 6369: a9 87       ).
    sta tempBlock+2                                                   ; 636b: 85 58       ..
    lda #0                                                            ; 636d: a9 00       ).
    sta tempBlock+10                                                  ; 636f: 85 60       ..
    lda #$b0 ; '0'                                                    ; 6371: a9 b0       )0
    sta tempBlock+11                                                  ; 6373: 85 61       ..
    jsr textOut                                                       ; 6375: 20 3f 84    ...
; $6378 referenced 1 time by $6350
c6378
    jsr drawPresent                                                   ; 6378: 20 e7 79    .g.
; $637b referenced 2 times by $6382, $6386
c637b
    jsr inputCheckForInput                                            ; 637b: 20 68 62    ...
    bne return_3                                                      ; 637e: d0 16       P.
    dec tempBlock+17                                                  ; 6380: c6 67       F.
    bne c637b                                                         ; 6382: d0 f7       Pw
    dec tempBlock+18                                                  ; 6384: c6 68       F.
    bne c637b                                                         ; 6386: d0 f3       Ps
    inc tempBlock+19                                                  ; 6388: e6 69       f.
    lda tempBlock+19                                                  ; 638a: a5 69       %.
    cmp #4                                                            ; 638c: c9 04       I.
    bcc c6393                                                         ; 638e: 90 03       ..
    jmp c62bb                                                         ; 6390: 4c bb 62    .;.

; $6393 referenced 1 time by $638e
c6393
    jmp c62c6                                                         ; 6393: 4c c6 62    .F.

; $6396 referenced 1 time by $637e
return_3
    rts                                                               ; 6396: 60          .

; $6397 referenced 2 times by $62b2, $62b8
uiShowHighScores
    ; On Entry:
    ;     Bit8765Mask, tempBlock+12 and zVramH are inputs
    lda #$ca ; 'J'                                                    ; 6397: a9 ca       )J
    sta tempBlock+14                                                  ; 6399: 85 64       ..
    lda #$b2 ; '2'                                                    ; 639b: a9 b2       )2
    sta tempBlock+15                                                  ; 639d: 85 65       ..
    lda #0                                                            ; 639f: a9 00       ).
    sta tempBlock+16                                                  ; 63a1: 85 66       ..
    sta tempBlock+17                                                  ; 63a3: 85 67       ..
; $63a5 referenced 2 times by $63e4, $63e8
c63a5
    ldy #3                                                            ; 63a5: a0 03        .
    ldx #0                                                            ; 63a7: a2 00       ".
    lda tempBlock+14                                                  ; 63a9: a5 64       %.
    sta tempBlock+1                                                   ; 63ab: 85 57       ..
    lda tempBlock+15                                                  ; 63ad: a5 65       %.
    sta tempBlock+2                                                   ; 63af: 85 58       ..
    jsr textBCDtoSZ                                                   ; 63b1: 20 f9 84    .y.
    dex                                                               ; 63b4: ca          J
    lda lb300,x                                                       ; 63b5: bd 00 b3    =.3
    cmp #$20                                                          ; 63b8: c9 20       I.
    bne c63ea                                                         ; 63ba: d0 2e       P.
    beq c63c6                                                         ; 63bc: f0 08       p.  ; ALWAYS branch

; $63be referenced 1 time by $6426
c63be
    inc tempBlock+16                                                  ; 63be: e6 66       f.
    lda tempBlock+16                                                  ; 63c0: a5 66       %.
    cmp #5                                                            ; 63c2: c9 05       I.
    bcc c63de                                                         ; 63c4: 90 18       ..
; $63c6 referenced 1 time by $63bc
c63c6
    lda tempBlock+17                                                  ; 63c6: a5 67       %.
    beq return_4                                                      ; 63c8: f0 13       p.
    lda #$e0 ; '`'                                                    ; 63ca: a9 e0       )`
    sta tempBlock+1                                                   ; 63cc: 85 57       ..
    lda #$86                                                          ; 63ce: a9 86       ).
    sta tempBlock+2                                                   ; 63d0: 85 58       ..
    lda #$0b                                                          ; 63d2: a9 0b       ).
    sta tempBlock+10                                                  ; 63d4: 85 60       ..
    lda #0                                                            ; 63d6: a9 00       ).
    sta tempBlock+11                                                  ; 63d8: 85 61       ..
    jsr textOut                                                       ; 63da: 20 3f 84    ...
; $63dd referenced 1 time by $63c8
return_4
    rts                                                               ; 63dd: 60          .

; $63de referenced 1 time by $63c4
c63de
    lda tempBlock+14                                                  ; 63de: a5 64       %.
    adc #3                                                            ; 63e0: 69 03       ..
    sta tempBlock+14                                                  ; 63e2: 85 64       ..
    bcc c63a5                                                         ; 63e4: 90 bf       .?
    inc tempBlock+15                                                  ; 63e6: e6 65       f.
    bne c63a5                                                         ; 63e8: d0 bb       P;
; $63ea referenced 1 time by $63ba
c63ea
    inc tempBlock+17                                                  ; 63ea: e6 67       f.
    inx                                                               ; 63ec: e8          h
    lda #$30                                                          ; 63ed: a9 30       ).
    sta lb300,x                                                       ; 63ef: 9d 00 b3    ..3
    ldx tempBlock+16                                                  ; 63f2: a6 66       &.
    lda #0                                                            ; 63f4: a9 00       ).
    sta tempBlock+1                                                   ; 63f6: 85 57       ..
    lda #$b3 ; '3'                                                    ; 63f8: a9 b3       )3
    sta tempBlock+2                                                   ; 63fa: 85 58       ..
    lda lacf4,x                                                       ; 63fc: bd f4 ac    =t,
    sta tempBlock+10                                                  ; 63ff: 85 60       ..
    lda lacef,x                                                       ; 6401: bd ef ac    =o,
    sta tempBlock+11                                                  ; 6404: 85 61       ..
    jsr textOut                                                       ; 6406: 20 3f 84    ...
    ldx tempBlock+16                                                  ; 6409: a6 66       &.
    ; Set tempBlock+1 to $b2d9 + the byte at lace5,X (16 bits)
    lda lace5,x                                                       ; 640b: bd e5 ac    =e,
    clc                                                               ; 640e: 18          .
    adc #$d9 ; 'Y'                                                    ; 640f: 69 d9       .Y
    sta tempBlock+1                                                   ; 6411: 85 57       ..
    lda #0                                                            ; 6413: a9 00       ).
    adc #$b2 ; '2'                                                    ; 6415: 69 b2       .2
    sta tempBlock+2                                                   ; 6417: 85 58       ..
    lda lacea,x                                                       ; 6419: bd ea ac    =j,
    sta tempBlock+10                                                  ; 641c: 85 60       ..
    lda lacef,x                                                       ; 641e: bd ef ac    =o,
    sta tempBlock+11                                                  ; 6421: 85 61       ..
    jsr textOut                                                       ; 6423: 20 3f 84    ...
    jmp c63be                                                         ; 6426: 4c be 63    .>.

; $6429 referenced 1 time by $62af
uiWriteName
    ; On Entry:
    ;     zVramH is an input
    lda #0                                                            ; 6429: a9 00       ).
    sta audioExplFrame                                                ; 642b: 85 98       ..
    lda #$2a                                                          ; 642d: a9 2a       ).
    sta tempBlock+12                                                  ; 642f: 85 62       ..
    ldx #0                                                            ; 6431: a2 00       ".
    stx tempBlock+11                                                  ; 6433: 86 61       ..
    stx tempBlock+13                                                  ; 6435: 86 63       ..
    lda #1                                                            ; 6437: a9 01       ).
    sta tempBlock+14                                                  ; 6439: 85 64       ..
    lda #1                                                            ; 643b: a9 01       ).
    sta tempBlock+15                                                  ; 643d: 85 65       ..
; $643f referenced 1 time by $64e9
c643f
    dec tempBlock+12                                                  ; 643f: c6 62       F.
    bpl c6448                                                         ; 6441: 10 05       ..
    lda #0                                                            ; 6443: a9 00       ).
    sta audioExplFrame                                                ; 6445: 85 98       ..
    rts                                                               ; 6447: 60          .

; $6448 referenced 1 time by $6441
c6448
    ldx tempBlock+11                                                  ; 6448: a6 61       &.
    lda laabb,x                                                       ; 644a: bd bb aa    =;*
    sta tempBlock                                                     ; 644d: 85 56       ..
    inx                                                               ; 644f: e8          h
    lda laabb,x                                                       ; 6450: bd bb aa    =;*
    sta tempBlock+2                                                   ; 6453: 85 58       ..
    inx                                                               ; 6455: e8          h
    lda laabb,x                                                       ; 6456: bd bb aa    =;*
    sta tempBlock+1                                                   ; 6459: 85 57       ..
    inx                                                               ; 645b: e8          h
    lda laabb,x                                                       ; 645c: bd bb aa    =;*
    sta tempBlock+3                                                   ; 645f: 85 59       ..
    inx                                                               ; 6461: e8          h
    stx tempBlock+11                                                  ; 6462: 86 61       ..
    ldy #2                                                            ; 6464: a0 02        .
    lda tempBlock+1                                                   ; 6466: a5 57       %.
    sec                                                               ; 6468: 38          .
    sbc tempBlock                                                     ; 6469: e5 56       e.
    bcs c6473                                                         ; 646b: b0 06       0.
    ; Negate A
    eor #$ff                                                          ; 646d: 49 ff       ..
    adc #1                                                            ; 646f: 69 01       ..
    ldy #0                                                            ; 6471: a0 00        .
; $6473 referenced 1 time by $646b
c6473
    sta tempBlock+4                                                   ; 6473: 85 5a       ..
    dey                                                               ; 6475: 88          .
    sty tempBlock+6                                                   ; 6476: 84 5c       ..
    ldy #2                                                            ; 6478: a0 02        .
    lda tempBlock+3                                                   ; 647a: a5 59       %.
    sec                                                               ; 647c: 38          .
    sbc tempBlock+2                                                   ; 647d: e5 58       e.
    bcs c6488                                                         ; 647f: b0 07       0.
    ; Negate A
    eor #$ff                                                          ; 6481: 49 ff       ..
    adc #1                                                            ; 6483: 69 01       ..
    ldy #0                                                            ; 6485: a0 00        .
    sec                                                               ; 6487: 38          .
; $6488 referenced 1 time by $647f
c6488
    sta tempBlock+5                                                   ; 6488: 85 5b       ..
    lda #0                                                            ; 648a: a9 00       ).
    sbc tempBlock+5                                                   ; 648c: e5 5b       e.
    sta tempBlock+8                                                   ; 648e: 85 5e       ..
    dey                                                               ; 6490: 88          .
    sty tempBlock+7                                                   ; 6491: 84 5d       ..
    lda tempBlock+4                                                   ; 6493: a5 5a       %.
    sec                                                               ; 6495: 38          .
    sbc tempBlock+5                                                   ; 6496: e5 5b       e.
    sta tempBlock+9                                                   ; 6498: 85 5f       ..
; $649a referenced 2 times by $650d, $651e
c649a
    ldx tempBlock                                                     ; 649a: a6 56       &.
    ldy tempBlock+2                                                   ; 649c: a4 58       $.
    jsr drawPlotXY                                                    ; 649e: 20 23 7f    ...
    jsr drawPresent                                                   ; 64a1: 20 e7 79    .g.
    ldx tempBlock                                                     ; 64a4: a6 56       &.
    ldy tempBlock+2                                                   ; 64a6: a4 58       $.
    jsr drawPlotXY                                                    ; 64a8: 20 23 7f    ...
    lda tempBlock+13                                                  ; 64ab: a5 63       %.
    bne c64dd                                                         ; 64ad: d0 2e       P.
    lda audioMask                                                     ; 64af: a5 96       %.
    beq c64c4                                                         ; 64b1: f0 11       p.
    ldy audioExplFrame                                                ; 64b3: a4 98       $.
    ldx #4                                                            ; 64b5: a2 04       ".
    jsr playNote                                                      ; 64b7: 20 69 60    ...
    dec audioExplFrame                                                ; 64ba: c6 98       F.
    dec audioExplFrame                                                ; 64bc: c6 98       F.
    bmi c64c4                                                         ; 64be: 30 04       ..
    dec audioExplFrame                                                ; 64c0: c6 98       F.
    dec audioExplFrame                                                ; 64c2: c6 98       F.
; $64c4 referenced 2 times by $64b1, $64be
c64c4
    jsr inputCheckForInput                                            ; 64c4: 20 68 62    ...
    sta tempBlock+13                                                  ; 64c7: 85 63       ..
    bne c64dd                                                         ; 64c9: d0 12       P.
    lda #1                                                            ; 64cb: a9 01       ).
    sta tempBlock+20                                                  ; 64cd: 85 6a       ..
    ldx #0                                                            ; 64cf: a2 00       ".
    ; Wait for 20552 cycles
; $64d1 referenced 1 time by $64db
loop_c64d1
    ldy #$10                                                          ; 64d1: a0 10        .
; $64d3 referenced 2 times by $64d4, $64d7
c64d3
    dex                                                               ; 64d3: ca          J
    bne c64d3                                                         ; 64d4: d0 fd       P}
    dey                                                               ; 64d6: 88          .
    bne c64d3                                                         ; 64d7: d0 fa       Pz
    dec tempBlock+20                                                  ; 64d9: c6 6a       F.
    bne loop_c64d1                                                    ; 64db: d0 f4       Pt
; $64dd referenced 2 times by $64ad, $64c9
c64dd
    lda tempBlock                                                     ; 64dd: a5 56       %.
    cmp tempBlock+1                                                   ; 64df: c5 57       E.
    bne c64ec                                                         ; 64e1: d0 09       P.
    lda tempBlock+2                                                   ; 64e3: a5 58       %.
    cmp tempBlock+3                                                   ; 64e5: c5 59       E.
    bne c64ec                                                         ; 64e7: d0 03       P.
    jmp c643f                                                         ; 64e9: 4c 3f 64    ...

; $64ec referenced 2 times by $64e1, $64e7
c64ec
    lda tempBlock+9                                                   ; 64ec: a5 5f       %.
    asl                                                               ; 64ee: 0a          .
    sta tempBlock+10                                                  ; 64ef: 85 60       ..
    lda tempBlock+8                                                   ; 64f1: a5 5e       %.
    sec                                                               ; 64f3: 38          .
    sbc tempBlock+10                                                  ; 64f4: e5 60       e.
    bpl c6506                                                         ; 64f6: 10 0e       ..
    lda tempBlock+9                                                   ; 64f8: a5 5f       %.
    sec                                                               ; 64fa: 38          .
    sbc tempBlock+5                                                   ; 64fb: e5 5b       e.
    sta tempBlock+9                                                   ; 64fd: 85 5f       ..
    lda tempBlock                                                     ; 64ff: a5 56       %.
    clc                                                               ; 6501: 18          .
    adc tempBlock+6                                                   ; 6502: 65 5c       ..
    sta tempBlock                                                     ; 6504: 85 56       ..
; $6506 referenced 1 time by $64f6
c6506
    lda tempBlock+4                                                   ; 6506: a5 5a       %.
    sec                                                               ; 6508: 38          .
    sbc tempBlock+10                                                  ; 6509: e5 60       e.
    bpl c6510                                                         ; 650b: 10 03       ..
    jmp c649a                                                         ; 650d: 4c 9a 64    ...

; $6510 referenced 1 time by $650b
c6510
    lda tempBlock+9                                                   ; 6510: a5 5f       %.
    clc                                                               ; 6512: 18          .
    adc tempBlock+4                                                   ; 6513: 65 5a       ..
    sta tempBlock+9                                                   ; 6515: 85 5f       ..
    lda tempBlock+2                                                   ; 6517: a5 58       %.
    clc                                                               ; 6519: 18          .
    adc tempBlock+7                                                   ; 651a: 65 5d       ..
    sta tempBlock+2                                                   ; 651c: 85 58       ..
    jmp c649a                                                         ; 651e: 4c 9a 64    ...

; $6521 referenced 4 times by $6645, $6651, $66ee, $8650
uiMainMenu
    ; On Entry:
    ;     tempBlock+12, tempBlock+14 and zVramH are inputs
    jsr drawClearScreen                                               ; 6521: 20 38 7e    ...
; $6524 referenced 1 time by $666c
c6524
    lda #$16                                                          ; 6524: a9 16       ).
    sta tempBlock+1                                                   ; 6526: 85 57       ..
    lda #$88                                                          ; 6528: a9 88       ).
    sta tempBlock+2                                                   ; 652a: 85 58       ..
    lda #$0a                                                          ; 652c: a9 0a       ).
    sta tempBlock+10                                                  ; 652e: 85 60       ..
    lda #$20                                                          ; 6530: a9 20       ).
    sta tempBlock+11                                                  ; 6532: 85 61       ..
    jsr textOut                                                       ; 6534: 20 3f 84    ...
    lda #$23                                                          ; 6537: a9 23       ).
    sta tempBlock+1                                                   ; 6539: 85 57       ..
    lda #$88                                                          ; 653b: a9 88       ).
    sta tempBlock+2                                                   ; 653d: 85 58       ..
    lda #$0d                                                          ; 653f: a9 0d       ).
    sta tempBlock+10                                                  ; 6541: 85 60       ..
    lda #$40                                                          ; 6543: a9 40       ).
    sta tempBlock+11                                                  ; 6545: 85 61       ..
    jsr textOut                                                       ; 6547: 20 3f 84    ...
    lda #$29                                                          ; 654a: a9 29       ).
    sta tempBlock+1                                                   ; 654c: 85 57       ..
    lda #$88                                                          ; 654e: a9 88       ).
    sta tempBlock+2                                                   ; 6550: 85 58       ..
    lda #$0d                                                          ; 6552: a9 0d       ).
    sta tempBlock+10                                                  ; 6554: 85 60       ..
    lda #$48                                                          ; 6556: a9 48       ).
    sta tempBlock+11                                                  ; 6558: 85 61       ..
    jsr textOut                                                       ; 655a: 20 3f 84    ...
    lda #$2f                                                          ; 655d: a9 2f       ).
    sta tempBlock+1                                                   ; 655f: 85 57       ..
    lda #$88                                                          ; 6561: a9 88       ).
    sta tempBlock+2                                                   ; 6563: 85 58       ..
    lda #0                                                            ; 6565: a9 00       ).
    sta tempBlock+10                                                  ; 6567: 85 60       ..
    lda #$58                                                          ; 6569: a9 58       ).
    sta tempBlock+11                                                  ; 656b: 85 61       ..
    jsr textOut                                                       ; 656d: 20 3f 84    ...
    lda #$50                                                          ; 6570: a9 50       ).
    sta tempBlock+1                                                   ; 6572: 85 57       ..
    lda #$88                                                          ; 6574: a9 88       ).
    sta tempBlock+2                                                   ; 6576: 85 58       ..
    lda #0                                                            ; 6578: a9 00       ).
    sta tempBlock+10                                                  ; 657a: 85 60       ..
    lda #$60                                                          ; 657c: a9 60       ).
    sta tempBlock+11                                                  ; 657e: 85 61       ..
    jsr textOut                                                       ; 6580: 20 3f 84    ...
    lda #$71                                                          ; 6583: a9 71       ).
    sta tempBlock+1                                                   ; 6585: 85 57       ..
    lda #$88                                                          ; 6587: a9 88       ).
    sta tempBlock+2                                                   ; 6589: 85 58       ..
    lda #2                                                            ; 658b: a9 02       ).
    sta tempBlock+10                                                  ; 658d: 85 60       ..
    lda #$68                                                          ; 658f: a9 68       ).
    sta tempBlock+11                                                  ; 6591: 85 61       ..
    jsr textOut                                                       ; 6593: 20 3f 84    ...
    lda #$8e                                                          ; 6596: a9 8e       ).
    sta tempBlock+1                                                   ; 6598: 85 57       ..
    lda #$88                                                          ; 659a: a9 88       ).
    sta tempBlock+2                                                   ; 659c: 85 58       ..
    lda #1                                                            ; 659e: a9 01       ).
    sta tempBlock+10                                                  ; 65a0: 85 60       ..
    lda #$70                                                          ; 65a2: a9 70       ).
    sta tempBlock+11                                                  ; 65a4: 85 61       ..
    jsr textOut                                                       ; 65a6: 20 3f 84    ...
    lda #$ad ; '-'                                                    ; 65a9: a9 ad       )-
    sta tempBlock+1                                                   ; 65ab: 85 57       ..
    lda #$88                                                          ; 65ad: a9 88       ).
    sta tempBlock+2                                                   ; 65af: 85 58       ..
    lda #5                                                            ; 65b1: a9 05       ).
    sta tempBlock+10                                                  ; 65b3: 85 60       ..
    lda #$78                                                          ; 65b5: a9 78       ).
    sta tempBlock+11                                                  ; 65b7: 85 61       ..
    jsr textOut                                                       ; 65b9: 20 3f 84    ...
    lda #$bd ; '='                                                    ; 65bc: a9 bd       )=
    sta tempBlock+1                                                   ; 65be: 85 57       ..
    lda #$88                                                          ; 65c0: a9 88       ).
    sta tempBlock+2                                                   ; 65c2: 85 58       ..
    lda #$0c                                                          ; 65c4: a9 0c       ).
    sta tempBlock+10                                                  ; 65c6: 85 60       ..
    lda #$80                                                          ; 65c8: a9 80       ).
    sta tempBlock+11                                                  ; 65ca: 85 61       ..
    jsr textOut                                                       ; 65cc: 20 3f 84    ...
    lda audioMask                                                     ; 65cf: a5 96       %.
    beq c6603                                                         ; 65d1: f0 30       p.
    bit Bit8432Mask                                                   ; 65d3: 24 77       ..
    bne c65ed                                                         ; 65d5: d0 16       P.
    lda #$d2 ; 'R'                                                    ; 65d7: a9 d2       )R
    sta tempBlock+1                                                   ; 65d9: 85 57       ..
    lda #$88                                                          ; 65db: a9 88       ).
    sta tempBlock+2                                                   ; 65dd: 85 58       ..
    lda #$14                                                          ; 65df: a9 14       ).
    sta tempBlock+10                                                  ; 65e1: 85 60       ..
    lda #$78                                                          ; 65e3: a9 78       ).
    sta tempBlock+11                                                  ; 65e5: 85 61       ..
    jsr textOut                                                       ; 65e7: 20 3f 84    ...
    jmp c6616                                                         ; 65ea: 4c 16 66    ...

; $65ed referenced 1 time by $65d5
c65ed
    lda #$c6 ; 'F'                                                    ; 65ed: a9 c6       )F
    sta tempBlock+1                                                   ; 65ef: 85 57       ..
    lda #$88                                                          ; 65f1: a9 88       ).
    sta tempBlock+2                                                   ; 65f3: 85 58       ..
    lda #$14                                                          ; 65f5: a9 14       ).
    sta tempBlock+10                                                  ; 65f7: 85 60       ..
    lda #$78                                                          ; 65f9: a9 78       ).
    sta tempBlock+11                                                  ; 65fb: 85 61       ..
    jsr textOut                                                       ; 65fd: 20 3f 84    ...
    jmp c6616                                                         ; 6600: 4c 16 66    ...

; $6603 referenced 1 time by $65d1
c6603
    lda #$de ; '^'                                                    ; 6603: a9 de       )^
    sta tempBlock+1                                                   ; 6605: 85 57       ..
    lda #$88                                                          ; 6607: a9 88       ).
    sta tempBlock+2                                                   ; 6609: 85 58       ..
    lda #$14                                                          ; 660b: a9 14       ).
    sta tempBlock+10                                                  ; 660d: 85 60       ..
    lda #$78                                                          ; 660f: a9 78       ).
    sta tempBlock+11                                                  ; 6611: 85 61       ..
    jsr textOut                                                       ; 6613: 20 3f 84    ...
; $6616 referenced 2 times by $65ea, $6600
c6616
    jsr drawPresent                                                   ; 6616: 20 e7 79    .g.
    lda #0                                                            ; 6619: a9 00       ).
    sta gameMode                                                      ; 661b: 85 7b       ..
    sta lb2ad                                                         ; 661d: 8d ad b2    .-2
    sta lastInput                                                     ; 6620: 85 92       ..
    lda #7                                                            ; 6622: a9 07       ).
    ldx #$7f                                                          ; 6624: a2 7f       ".
    ldy #$66                                                          ; 6626: a0 66        .
    jsr uiHandleOptions                                               ; 6628: 20 fd 66    .}.
    cpx #8                                                            ; 662b: e0 08       `.
    bne c6630                                                         ; 662d: d0 01       P.
    rts                                                               ; 662f: 60          .

; $6630 referenced 1 time by $662d
c6630
    cpx #2                                                            ; 6630: e0 02       `.
    bcs c6639                                                         ; 6632: b0 05       0.
    stx numPlayers                                                    ; 6634: 86 79       ..
    jmp gamePlay                                                      ; 6636: 4c ce 70    .N.

; $6639 referenced 1 time by $6632
c6639
    bne c663e                                                         ; 6639: d0 03       P.
    jmp uiTrainerMode                                                 ; 663b: 4c 86 66    ...

; $663e referenced 1 time by $6639
c663e
    ; If X is 3 go to c6642, if 4 go to c664c, if 5 go to c6658, otherwise go to c666f
    cpx #3                                                            ; 663e: e0 03       `.
    bne c6648                                                         ; 6640: d0 06       P.
c6642
    jsr editLoop                                                      ; 6642: 20 f0 6d    .p.
    jmp uiMainMenu                                                    ; 6645: 4c 21 65    ...

; $6648 referenced 1 time by $6640
c6648
    cpx #4                                                            ; 6648: e0 04       `.
    bne c6654                                                         ; 664a: d0 08       P.
c664c
    lda #1                                                            ; 664c: a9 01       ).
    jsr uiFileLoadSave                                                ; 664e: 20 0d 6c    ...
    jmp uiMainMenu                                                    ; 6651: 4c 21 65    ...

; $6654 referenced 1 time by $664a
c6654
    cpx #5                                                            ; 6654: e0 05       `.
    bne c666f                                                         ; 6656: d0 17       P.
c6658
    lda audioMask                                                     ; 6658: a5 96       %.
    beq c6668                                                         ; 665a: f0 0c       p.
    bit Bit8432Mask                                                   ; 665c: 24 77       ..
    bne c6664                                                         ; 665e: d0 04       P.
    lda #0                                                            ; 6660: a9 00       ).
    beq c666a                                                         ; 6662: f0 06       p.  ; ALWAYS branch

; $6664 referenced 1 time by $665e
c6664
    lda #$71                                                          ; 6664: a9 71       ).
    bne c666a                                                         ; 6666: d0 02       P.  ; ALWAYS branch

; $6668 referenced 1 time by $665a
c6668
    lda #$7f                                                          ; 6668: a9 7f       ).
; $666a referenced 2 times by $6662, $6666
c666a
    sta audioMask                                                     ; 666a: 85 96       ..
    jmp c6524                                                         ; 666c: 4c 24 65    ...

; $666f referenced 1 time by $6656
c666f
    inc PWREDUP                                                       ; 666f: ee f4 03    nt.
    jsr MLI                                                           ; 6672: 20 00 bf    ..? ; ProDOS: quit to the next program
    dfb MLI_QUIT                                                      ; 6675: 65          .
    da quit_params                                                    ; 6676: 78 66       ..
quit_params
    dfb 4                                                             ; 6678: 04          .   ; Parameter count
    dfb 0                                                             ; 6679: 00          .   ; Quit type
    da 0                                                              ; 667a: 00 00       ..  ; Reserved
    dfb 0                                                             ; 667c: 00          .   ; Reserved
    da 0                                                              ; 667d: 00 00       ..  ; Reserved
    dfb $31, $32, $54, $45, $4c, $53, $51                             ; 667f: 31 32 54... ...

; $6686 referenced 1 time by $663b
uiTrainerMode
    jsr drawClearScreen                                               ; 6686: 20 38 7e    ...
    lda #$ea ; 'j'                                                    ; 6689: a9 ea       )j
    sta tempBlock+1                                                   ; 668b: 85 57       ..
    lda #$88                                                          ; 668d: a9 88       ).
    sta tempBlock+2                                                   ; 668f: 85 58       ..
    lda #$0b                                                          ; 6691: a9 0b       ).
    sta tempBlock+10                                                  ; 6693: 85 60       ..
    lda #$20                                                          ; 6695: a9 20       ).
    sta tempBlock+11                                                  ; 6697: 85 61       ..
    jsr textOut                                                       ; 6699: 20 3f 84    ...
    lda #$f8 ; 'x'                                                    ; 669c: a9 f8       )x
    sta tempBlock+1                                                   ; 669e: 85 57       ..
    lda #$88                                                          ; 66a0: a9 88       ).
    sta tempBlock+2                                                   ; 66a2: 85 58       ..
    lda #2                                                            ; 66a4: a9 02       ).
    sta tempBlock+10                                                  ; 66a6: 85 60       ..
    lda #$60                                                          ; 66a8: a9 60       ).
    sta tempBlock+11                                                  ; 66aa: 85 61       ..
    jsr textOut                                                       ; 66ac: 20 3f 84    ...
    lda #$16                                                          ; 66af: a9 16       ).
    sta tempBlock+1                                                   ; 66b1: 85 57       ..
    lda #$89                                                          ; 66b3: a9 89       ).
    sta tempBlock+2                                                   ; 66b5: 85 58       ..
    lda #8                                                            ; 66b7: a9 08       ).
    sta tempBlock+10                                                  ; 66b9: 85 60       ..
    lda #$68                                                          ; 66bb: a9 68       ).
    sta tempBlock+11                                                  ; 66bd: 85 61       ..
    jsr textOut                                                       ; 66bf: 20 3f 84    ...
    lda #$28                                                          ; 66c2: a9 28       ).
    sta tempBlock+1                                                   ; 66c4: 85 57       ..
    lda #$89                                                          ; 66c6: a9 89       ).
    sta tempBlock+2                                                   ; 66c8: 85 58       ..
    lda #3                                                            ; 66ca: a9 03       ).
    sta tempBlock+10                                                  ; 66cc: 85 60       ..
    lda #$b8 ; '8'                                                    ; 66ce: a9 b8       )8
    sta tempBlock+11                                                  ; 66d0: 85 61       ..
    jsr textOut                                                       ; 66d2: 20 3f 84    ...
    jsr drawPresent                                                   ; 66d5: 20 e7 79    .g.
    lda #1                                                            ; 66d8: a9 01       ).
    sta gameMode                                                      ; 66da: 85 7b       ..
    lda #5                                                            ; 66dc: a9 05       ).
    ldx #$f8 ; 'x'                                                    ; 66de: a2 f8       "x
    ldy #$66                                                          ; 66e0: a0 66        .
    jsr uiHandleOptions                                               ; 66e2: 20 fd 66    .}.
    cpx #4                                                            ; 66e5: e0 04       `.
    bcc c66f1                                                         ; 66e7: 90 08       ..
    cpx #6                                                            ; 66e9: e0 06       `.
    bne c66ee                                                         ; 66eb: d0 01       P.
    rts                                                               ; 66ed: 60          .

; $66ee referenced 1 time by $66eb
c66ee
    jmp uiMainMenu                                                    ; 66ee: 4c 21 65    ...

; $66f1 referenced 1 time by $66e7
c66f1
    stx lb2ad                                                         ; 66f1: 8e ad b2    .-2
    jmp gamePlay                                                      ; 66f4: 4c ce 70    .N.

    dfb $60, $31, $32, $33, $34, $1b                                  ; 66f7: 60 31 32... ...

; $66fd referenced 2 times by $6628, $66e2
uiHandleOptions
    ; On Entry:
    ;     A: 5 or 7
    ;     X: $7f or $f8
    ;     Y: $66
    ;     Bit7Mask and Bit8Mask are inputs
    sta l671e                                                         ; 66fd: 8d 1e 67    ...
    stx l6720                                                         ; 6700: 8e 20 67    ...
    sty l6721                                                         ; 6703: 8c 21 67    ... ; Y=$66
    lda #0                                                            ; 6706: a9 00       ).
    bit KBDSTRB                                                       ; 6708: 2c 10 c0    ..@ ; Clear the keyboard strobe
    sta lastInput                                                     ; 670b: 85 92       ..
; $670d referenced 2 times by $6710, $6727
c670d
    jsr inputCheckForInput                                            ; 670d: 20 68 62    ...
    beq c670d                                                         ; 6710: f0 fb       p{
    bit KBDSTRB                                                       ; 6712: 2c 10 c0    ..@ ; Clear the keyboard strobe
    cmp l671e                                                         ; 6715: cd 1e 67    M..
    bcs c671d                                                         ; 6718: b0 03       0.
    tax                                                               ; 671a: aa          *
    dex                                                               ; 671b: ca          J
    rts                                                               ; 671c: 60          .

; $671d referenced 1 time by $6718
c671d
l671e equ c671d+1
    ldx #0                                                            ; 671d: a2 00       ".
; $671e referenced 2 times by $66fd, $6715
    ; Search X+1 bytes from the address in l6720 for A
; $671f referenced 1 time by $6725
loop_c671f
l6720 equ loop_c671f+1
l6721 equ loop_c671f+2
    cmp lffff,x                                                       ; 671f: dd ff ff    ]..
; $6720 referenced 1 time by $6700
; $6721 referenced 1 time by $6703
    beq return_5                                                      ; 6722: f0 05       p.
    dex                                                               ; 6724: ca          J
    bpl loop_c671f                                                    ; 6725: 10 f8       .x
    bmi c670d                                                         ; 6727: 30 e4       .d  ; ALWAYS branch

; $6729 referenced 1 time by $6722
return_5
    rts                                                               ; 6729: 60          .

; $672a referenced 1 time by $6e61
uiShowEditHelp
    lda #0                                                            ; 672a: a9 00       ).
    bit KBDSTRB                                                       ; 672c: 2c 10 c0    ..@ ; Clear the keyboard strobe
    sta lastInput                                                     ; 672f: 85 92       ..
    jsr drawClearScreen                                               ; 6731: 20 38 7e    ...
    lda #$85                                                          ; 6734: a9 85       ).
    sta tempBlock+1                                                   ; 6736: 85 57       ..
    lda #$89                                                          ; 6738: a9 89       ).
    sta tempBlock+2                                                   ; 673a: 85 58       ..
    lda #4                                                            ; 673c: a9 04       ).
    sta tempBlock+10                                                  ; 673e: 85 60       ..
    lda #0                                                            ; 6740: a9 00       ).
    sta tempBlock+11                                                  ; 6742: 85 61       ..
    jsr textOut                                                       ; 6744: 20 3f 84    ...
    lda #$9f                                                          ; 6747: a9 9f       ).
    sta tempBlock+1                                                   ; 6749: 85 57       ..
    lda #$89                                                          ; 674b: a9 89       ).
    sta tempBlock+2                                                   ; 674d: 85 58       ..
    lda #4                                                            ; 674f: a9 04       ).
    sta tempBlock+10                                                  ; 6751: 85 60       ..
    lda #8                                                            ; 6753: a9 08       ).
    sta tempBlock+11                                                  ; 6755: 85 61       ..
    jsr textOut                                                       ; 6757: 20 3f 84    ...
    lda #$b9 ; '9'                                                    ; 675a: a9 b9       )9
    sta tempBlock+1                                                   ; 675c: 85 57       ..
    lda #$89                                                          ; 675e: a9 89       ).
    sta tempBlock+2                                                   ; 6760: 85 58       ..
    lda #0                                                            ; 6762: a9 00       ).
    sta tempBlock+10                                                  ; 6764: 85 60       ..
    lda #$18                                                          ; 6766: a9 18       ).
    sta tempBlock+11                                                  ; 6768: 85 61       ..
    jsr textOut                                                       ; 676a: 20 3f 84    ...
    lda #$d3 ; 'S'                                                    ; 676d: a9 d3       )S
    sta tempBlock+1                                                   ; 676f: 85 57       ..
    lda #$89                                                          ; 6771: a9 89       ).
    sta tempBlock+2                                                   ; 6773: 85 58       ..
    lda #0                                                            ; 6775: a9 00       ).
    sta tempBlock+10                                                  ; 6777: 85 60       ..
    lda #$28                                                          ; 6779: a9 28       ).
    sta tempBlock+11                                                  ; 677b: 85 61       ..
    jsr textOut                                                       ; 677d: 20 3f 84    ...
    lda #$f4 ; 't'                                                    ; 6780: a9 f4       )t
    sta tempBlock+1                                                   ; 6782: 85 57       ..
    lda #$89                                                          ; 6784: a9 89       ).
    sta tempBlock+2                                                   ; 6786: 85 58       ..
    lda #0                                                            ; 6788: a9 00       ).
    sta tempBlock+10                                                  ; 678a: 85 60       ..
    lda #$30                                                          ; 678c: a9 30       ).
    sta tempBlock+11                                                  ; 678e: 85 61       ..
    jsr textOut                                                       ; 6790: 20 3f 84    ...
    lda #$10                                                          ; 6793: a9 10       ).
    sta tempBlock+1                                                   ; 6795: 85 57       ..
    lda #$8a                                                          ; 6797: a9 8a       ).
    sta tempBlock+2                                                   ; 6799: 85 58       ..
    lda #0                                                            ; 679b: a9 00       ).
    sta tempBlock+10                                                  ; 679d: 85 60       ..
    lda #$40                                                          ; 679f: a9 40       ).
    sta tempBlock+11                                                  ; 67a1: 85 61       ..
    jsr textOut                                                       ; 67a3: 20 3f 84    ...
    lda #$2e                                                          ; 67a6: a9 2e       ).
    sta tempBlock+1                                                   ; 67a8: 85 57       ..
    lda #$8a                                                          ; 67aa: a9 8a       ).
    sta tempBlock+2                                                   ; 67ac: 85 58       ..
    lda #0                                                            ; 67ae: a9 00       ).
    sta tempBlock+10                                                  ; 67b0: 85 60       ..
    lda #$48                                                          ; 67b2: a9 48       ).
    sta tempBlock+11                                                  ; 67b4: 85 61       ..
    jsr textOut                                                       ; 67b6: 20 3f 84    ...
    lda #$2f                                                          ; 67b9: a9 2f       ).
    sta tempBlock+1                                                   ; 67bb: 85 57       ..
    lda #$8a                                                          ; 67bd: a9 8a       ).
    sta tempBlock+2                                                   ; 67bf: 85 58       ..
    lda #0                                                            ; 67c1: a9 00       ).
    sta tempBlock+10                                                  ; 67c3: 85 60       ..
    lda #$58                                                          ; 67c5: a9 58       ).
    sta tempBlock+11                                                  ; 67c7: 85 61       ..
    jsr textOut                                                       ; 67c9: 20 3f 84    ...
    lda #$49                                                          ; 67cc: a9 49       ).
    sta tempBlock+1                                                   ; 67ce: 85 57       ..
    lda #$8a                                                          ; 67d0: a9 8a       ).
    sta tempBlock+2                                                   ; 67d2: 85 58       ..
    lda #0                                                            ; 67d4: a9 00       ).
    sta tempBlock+10                                                  ; 67d6: 85 60       ..
    lda #$60                                                          ; 67d8: a9 60       ).
    sta tempBlock+11                                                  ; 67da: 85 61       ..
    jsr textOut                                                       ; 67dc: 20 3f 84    ...
    lda #$66                                                          ; 67df: a9 66       ).
    sta tempBlock+1                                                   ; 67e1: 85 57       ..
    lda #$8a                                                          ; 67e3: a9 8a       ).
    sta tempBlock+2                                                   ; 67e5: 85 58       ..
    lda #0                                                            ; 67e7: a9 00       ).
    sta tempBlock+10                                                  ; 67e9: 85 60       ..
    lda #$70                                                          ; 67eb: a9 70       ).
    sta tempBlock+11                                                  ; 67ed: 85 61       ..
    jsr textOut                                                       ; 67ef: 20 3f 84    ...
    lda #$86                                                          ; 67f2: a9 86       ).
    sta tempBlock+1                                                   ; 67f4: 85 57       ..
    lda #$8a                                                          ; 67f6: a9 8a       ).
    sta tempBlock+2                                                   ; 67f8: 85 58       ..
    lda #0                                                            ; 67fa: a9 00       ).
    sta tempBlock+10                                                  ; 67fc: 85 60       ..
    lda #$78                                                          ; 67fe: a9 78       ).
    sta tempBlock+11                                                  ; 6800: 85 61       ..
    jsr textOut                                                       ; 6802: 20 3f 84    ...
    lda #$9e                                                          ; 6805: a9 9e       ).
    sta tempBlock+1                                                   ; 6807: 85 57       ..
    lda #$8a                                                          ; 6809: a9 8a       ).
    sta tempBlock+2                                                   ; 680b: 85 58       ..
    lda #0                                                            ; 680d: a9 00       ).
    sta tempBlock+10                                                  ; 680f: 85 60       ..
    lda #$88                                                          ; 6811: a9 88       ).
    sta tempBlock+11                                                  ; 6813: 85 61       ..
    jsr textOut                                                       ; 6815: 20 3f 84    ...
    lda #$b6 ; '6'                                                    ; 6818: a9 b6       )6
    sta tempBlock+1                                                   ; 681a: 85 57       ..
    lda #$8a                                                          ; 681c: a9 8a       ).
    sta tempBlock+2                                                   ; 681e: 85 58       ..
    lda #0                                                            ; 6820: a9 00       ).
    sta tempBlock+10                                                  ; 6822: 85 60       ..
    lda #$90                                                          ; 6824: a9 90       ).
    sta tempBlock+11                                                  ; 6826: 85 61       ..
    jsr textOut                                                       ; 6828: 20 3f 84    ...
    lda #$d0 ; 'P'                                                    ; 682b: a9 d0       )P
    sta tempBlock+1                                                   ; 682d: 85 57       ..
    lda #$8a                                                          ; 682f: a9 8a       ).
    sta tempBlock+2                                                   ; 6831: 85 58       ..
    lda #0                                                            ; 6833: a9 00       ).
    sta tempBlock+10                                                  ; 6835: 85 60       ..
    lda #$98                                                          ; 6837: a9 98       ).
    sta tempBlock+11                                                  ; 6839: 85 61       ..
    jsr textOut                                                       ; 683b: 20 3f 84    ...
    lda #$e7 ; 'g'                                                    ; 683e: a9 e7       )g
    sta tempBlock+1                                                   ; 6840: 85 57       ..
    lda #$8a                                                          ; 6842: a9 8a       ).
    sta tempBlock+2                                                   ; 6844: 85 58       ..
    lda #4                                                            ; 6846: a9 04       ).
    sta tempBlock+10                                                  ; 6848: 85 60       ..
    lda #$a8 ; '('                                                    ; 684a: a9 a8       )(
    sta tempBlock+11                                                  ; 684c: 85 61       ..
    jsr textOut                                                       ; 684e: 20 3f 84    ...
    lda #$ff                                                          ; 6851: a9 ff       ).
    sta tempBlock+1                                                   ; 6853: 85 57       ..
    lda #$8a                                                          ; 6855: a9 8a       ).
    sta tempBlock+2                                                   ; 6857: 85 58       ..
    lda #4                                                            ; 6859: a9 04       ).
    sta tempBlock+10                                                  ; 685b: 85 60       ..
    lda #$b0 ; '0'                                                    ; 685d: a9 b0       )0
    sta tempBlock+11                                                  ; 685f: 85 61       ..
    jsr textOut                                                       ; 6861: 20 3f 84    ...
    lda #$16                                                          ; 6864: a9 16       ).
    sta tempBlock+1                                                   ; 6866: 85 57       ..
    lda #$8b                                                          ; 6868: a9 8b       ).
    sta tempBlock+2                                                   ; 686a: 85 58       ..
    lda #3                                                            ; 686c: a9 03       ).
    sta tempBlock+10                                                  ; 686e: 85 60       ..
    lda #$b8 ; '8'                                                    ; 6870: a9 b8       )8
    sta tempBlock+11                                                  ; 6872: 85 61       ..
    jsr textOut                                                       ; 6874: 20 3f 84    ...
    jsr drawPresent                                                   ; 6877: 20 e7 79    .g.
; $687a referenced 1 time by $687d
loop_c687a
    jsr inputCheckForInput                                            ; 687a: 20 68 62    ...
    beq loop_c687a                                                    ; 687d: f0 fb       p{
    jsr drawClearScreen                                               ; 687f: 20 38 7e    ...
    lda #2                                                            ; 6882: a9 02       ).
    sta updateHUD                                                     ; 6884: 85 8d       ..
    rts                                                               ; 6886: 60          .

; $6887 referenced 1 time by $76a5
uiWinScreen
    ; On Entry:
    ;     backLayer and tempBlock+12 are inputs
    jsr drawClearScreen                                               ; 6887: 20 38 7e    ...
    lda #0                                                            ; 688a: a9 00       ).
    sta tempBlock+14                                                  ; 688c: 85 64       ..
    lda #2                                                            ; 688e: a9 02       ).
    sta tempBlock+15                                                  ; 6890: 85 65       ..
    jsr drawPresent                                                   ; 6892: 20 e7 79    .g.
    lda #$31                                                          ; 6895: a9 31       ).
    sta tempBlock+1                                                   ; 6897: 85 57       ..
    lda #$8b                                                          ; 6899: a9 8b       ).
    sta tempBlock+2                                                   ; 689b: 85 58       ..
    lda #$0d                                                          ; 689d: a9 0d       ).
    sta tempBlock+10                                                  ; 689f: 85 60       ..
    lda #0                                                            ; 68a1: a9 00       ).
    sta tempBlock+11                                                  ; 68a3: 85 61       ..
    jsr textOut                                                       ; 68a5: 20 3f 84    ...
    lda #$37                                                          ; 68a8: a9 37       ).
    sta tempBlock+1                                                   ; 68aa: 85 57       ..
    lda #$8b                                                          ; 68ac: a9 8b       ).
    sta tempBlock+2                                                   ; 68ae: 85 58       ..
    lda #8                                                            ; 68b0: a9 08       ).
    sta tempBlock+12                                                  ; 68b2: 85 62       ..
    lda #4                                                            ; 68b4: a9 04       ).
    sta tempBlock+13                                                  ; 68b6: 85 63       ..
    lda #1                                                            ; 68b8: a9 01       ).
    sta tempBlock+14                                                  ; 68ba: 85 64       ..
    lda #1                                                            ; 68bc: a9 01       ).
    sta tempBlock+15                                                  ; 68be: 85 65       ..
    jsr textBigPrint                                                  ; 68c0: 20 7a 84    ...
    lda #$3e                                                          ; 68c3: a9 3e       ).
    sta tempBlock+1                                                   ; 68c5: 85 57       ..
    lda #$8b                                                          ; 68c7: a9 8b       ).
    sta tempBlock+2                                                   ; 68c9: 85 58       ..
    lda #3                                                            ; 68cb: a9 03       ).
    sta tempBlock+12                                                  ; 68cd: 85 62       ..
    lda #$0d                                                          ; 68cf: a9 0d       ).
    sta tempBlock+13                                                  ; 68d1: 85 63       ..
    lda #2                                                            ; 68d3: a9 02       ).
    sta tempBlock+14                                                  ; 68d5: 85 64       ..
    lda #2                                                            ; 68d7: a9 02       ).
    sta tempBlock+15                                                  ; 68d9: 85 65       ..
    jsr textBigPrint                                                  ; 68db: 20 7a 84    ...
    lda lb2ad                                                         ; 68de: ad ad b2    --2
    beq c6901                                                         ; 68e1: f0 1e       p.
    lda #$43                                                          ; 68e3: a9 43       ).
    sta tempBlock+1                                                   ; 68e5: 85 57       ..
    lda #$8b                                                          ; 68e7: a9 8b       ).
    sta tempBlock+2                                                   ; 68e9: 85 58       ..
    lda #2                                                            ; 68eb: a9 02       ).
    sta tempBlock+12                                                  ; 68ed: 85 62       ..
    lda #$1d                                                          ; 68ef: a9 1d       ).
    sta tempBlock+13                                                  ; 68f1: 85 63       ..
    lda #3                                                            ; 68f3: a9 03       ).
    sta tempBlock+14                                                  ; 68f5: 85 64       ..
    lda #3                                                            ; 68f7: a9 03       ).
    sta tempBlock+15                                                  ; 68f9: 85 65       ..
    jsr textBigPrint                                                  ; 68fb: 20 7a 84    ...
    jmp c691c                                                         ; 68fe: 4c 1c 69    ...

; $6901 referenced 1 time by $68e1
c6901
    lda #$47                                                          ; 6901: a9 47       ).
    sta tempBlock+1                                                   ; 6903: 85 57       ..
    lda #$8b                                                          ; 6905: a9 8b       ).
    sta tempBlock+2                                                   ; 6907: 85 58       ..
    lda #4                                                            ; 6909: a9 04       ).
    sta tempBlock+12                                                  ; 690b: 85 62       ..
    lda #$1d                                                          ; 690d: a9 1d       ).
    sta tempBlock+13                                                  ; 690f: 85 63       ..
    lda #2                                                            ; 6911: a9 02       ).
    sta tempBlock+14                                                  ; 6913: 85 64       ..
    lda #3                                                            ; 6915: a9 03       ).
    sta tempBlock+15                                                  ; 6917: 85 65       ..
    jsr textBigPrint                                                  ; 6919: 20 7a 84    ...
; $691c referenced 1 time by $68fe
c691c
    jsr drawPresent                                                   ; 691c: 20 e7 79    .g.
    lda #0                                                            ; 691f: a9 00       ).
    bit KBDSTRB                                                       ; 6921: 2c 10 c0    ..@ ; Clear the keyboard strobe
    sta lastInput                                                     ; 6924: 85 92       ..
; $6926 referenced 1 time by $693c
loop_c6926
    dec tempBlock+14                                                  ; 6926: c6 64       F.
    bne c6939                                                         ; 6928: d0 0f       P.
    dec tempBlock+15                                                  ; 692a: c6 65       F.
    bne c6939                                                         ; 692c: d0 0b       P.
    ldy #0                                                            ; 692e: a0 00        .
    sty tempBlock+14                                                  ; 6930: 84 64       ..
    ldy #2                                                            ; 6932: a0 02        .
    sty tempBlock+15                                                  ; 6934: 84 65       ..
    jsr drawInvertVisibleScreen                                       ; 6936: 20 02 7f    ...
; $6939 referenced 2 times by $6928, $692c
c6939
    jsr inputCheckForInput                                            ; 6939: 20 68 62    ...
    beq loop_c6926                                                    ; 693c: f0 e8       ph
    rts                                                               ; 693e: 60          .

; $693f referenced 1 time by $70dd
uiShowGameLabels
    ; On Entry:
    ;     tempBlock+12, tempBlock+14 and zVramH are inputs
    lda #2                                                            ; 693f: a9 02       ).
    sta updateHUD                                                     ; 6941: 85 8d       ..
; $6943 referenced 1 time by $69b2
c6943
    lda #$9c                                                          ; 6943: a9 9c       ).
    sta tempBlock+1                                                   ; 6945: 85 57       ..
    lda #$86                                                          ; 6947: a9 86       ).
    sta tempBlock+2                                                   ; 6949: 85 58       ..
    lda #0                                                            ; 694b: a9 00       ).
    sta tempBlock+10                                                  ; 694d: 85 60       ..
    lda #0                                                            ; 694f: a9 00       ).
    sta tempBlock+11                                                  ; 6951: 85 61       ..
    jsr textOut                                                       ; 6953: 20 3f 84    ...
    lda #$fe ; '~'                                                    ; 6956: a9 fe       )~
    sta tempBlock+1                                                   ; 6958: 85 57       ..
    lda #$b2 ; '2'                                                    ; 695a: a9 b2       )2
    sta tempBlock+2                                                   ; 695c: 85 58       ..
    lda #$11                                                          ; 695e: a9 11       ).
    sta tempBlock+10                                                  ; 6960: 85 60       ..
    lda #0                                                            ; 6962: a9 00       ).
    sta tempBlock+11                                                  ; 6964: 85 61       ..
    jsr textOut                                                       ; 6966: 20 3f 84    ...
    lda #$bd ; '='                                                    ; 6969: a9 bd       )=
    sta tempBlock+1                                                   ; 696b: 85 57       ..
    lda #$86                                                          ; 696d: a9 86       ).
    sta tempBlock+2                                                   ; 696f: 85 58       ..
    lda #0                                                            ; 6971: a9 00       ).
    sta tempBlock+10                                                  ; 6973: 85 60       ..
    lda #$b8 ; '8'                                                    ; 6975: a9 b8       )8
    sta tempBlock+11                                                  ; 6977: 85 61       ..
    jsr textOut                                                       ; 6979: 20 3f 84    ...
    lda gameMode                                                      ; 697c: a5 7b       %.
    bne c6995                                                         ; 697e: d0 15       P.
    lda #$c4 ; 'D'                                                    ; 6980: a9 c4       )D
    sta tempBlock+1                                                   ; 6982: 85 57       ..
    lda #$86                                                          ; 6984: a9 86       ).
    sta tempBlock+2                                                   ; 6986: 85 58       ..
    lda #$17                                                          ; 6988: a9 17       ).
    sta tempBlock+10                                                  ; 698a: 85 60       ..
    lda #$b8 ; '8'                                                    ; 698c: a9 b8       )8
    sta tempBlock+11                                                  ; 698e: 85 61       ..
    jsr textOut                                                       ; 6990: 20 3f 84    ...
    beq c69a8                                                         ; 6993: f0 13       p.  ; ALWAYS branch

; $6995 referenced 1 time by $697e
c6995
    lda #$ca ; 'J'                                                    ; 6995: a9 ca       )J
    sta tempBlock+1                                                   ; 6997: 85 57       ..
    lda #$86                                                          ; 6999: a9 86       ).
    sta tempBlock+2                                                   ; 699b: 85 58       ..
    lda #$18                                                          ; 699d: a9 18       ).
    sta tempBlock+10                                                  ; 699f: 85 60       ..
    lda #$b8 ; '8'                                                    ; 69a1: a9 b8       )8
    sta tempBlock+11                                                  ; 69a3: 85 61       ..
    jsr textOut                                                       ; 69a5: 20 3f 84    ...
; $69a8 referenced 1 time by $6993
c69a8
    jsr uiUpdateGameHud                                               ; 69a8: 20 b6 69    .6.
    jsr drawPresent                                                   ; 69ab: 20 e7 79    .g.
    lda updateHUD                                                     ; 69ae: a5 8d       %.
    beq return_6                                                      ; 69b0: f0 03       p.
    jmp c6943                                                         ; 69b2: 4c 43 69    ...

; $69b5 referenced 1 time by $69b0
return_6
    rts                                                               ; 69b5: 60          .

; $69b6 referenced 3 times by $69a8, $714c, $7685
uiUpdateGameHud
    ; On Entry:
    ;     tempBlock+12, tempBlock+14 and zVramH are inputs
    clc                                                               ; 69b6: 18          .
    lda lb2ad                                                         ; 69b7: ad ad b2    --2
    adc #$31                                                          ; 69ba: 69 31       ..
    sta lb2fc                                                         ; 69bc: 8d fc b2    .|2
    lda #$fc ; '|'                                                    ; 69bf: a9 fc       )|
    sta tempBlock+1                                                   ; 69c1: 85 57       ..
    lda #$b2 ; '2'                                                    ; 69c3: a9 b2       )2
    sta tempBlock+2                                                   ; 69c5: 85 58       ..
    lda #6                                                            ; 69c7: a9 06       ).
    sta tempBlock+10                                                  ; 69c9: 85 60       ..
    lda #0                                                            ; 69cb: a9 00       ).
    sta tempBlock+11                                                  ; 69cd: 85 61       ..
    jsr textOut                                                       ; 69cf: 20 3f 84    ...
    lda #8                                                            ; 69d2: a9 08       ).
    sta tempBlock+1                                                   ; 69d4: 85 57       ..
    lda #$b3 ; '3'                                                    ; 69d6: a9 b3       )3
    sta tempBlock+2                                                   ; 69d8: 85 58       ..
    lda #6                                                            ; 69da: a9 06       ).
    sta tempBlock+10                                                  ; 69dc: 85 60       ..
    lda #$b8 ; '8'                                                    ; 69de: a9 b8       )8
    sta tempBlock+11                                                  ; 69e0: 85 61       ..
    jsr textOut                                                       ; 69e2: 20 3f 84    ...
    lda #$aa ; '*'                                                    ; 69e5: a9 aa       )*
    sta tempBlock+1                                                   ; 69e7: 85 57       ..
    lda #$b2 ; '2'                                                    ; 69e9: a9 b2       )2
    sta tempBlock+2                                                   ; 69eb: 85 58       ..
    ldy #3                                                            ; 69ed: a0 03        .
    ldx #0                                                            ; 69ef: a2 00       ".
    jsr textBCDtoSZ                                                   ; 69f1: 20 f9 84    .y.
    lda #0                                                            ; 69f4: a9 00       ).
    sta tempBlock+1                                                   ; 69f6: 85 57       ..
    lda #$b3 ; '3'                                                    ; 69f8: a9 b3       )3
    sta tempBlock+2                                                   ; 69fa: 85 58       ..
    lda #$19                                                          ; 69fc: a9 19       ).
    sta tempBlock+10                                                  ; 69fe: 85 60       ..
    lda #0                                                            ; 6a00: a9 00       ).
    sta tempBlock+11                                                  ; 6a02: 85 61       ..
    jsr textOut                                                       ; 6a04: 20 3f 84    ...
    lda gameMode                                                      ; 6a07: a5 7b       %.
    bne c6a2d                                                         ; 6a09: d0 22       P.
    lda #$a9 ; ')'                                                    ; 6a0b: a9 a9       ))
    sta tempBlock+1                                                   ; 6a0d: 85 57       ..
    lda #$b2 ; '2'                                                    ; 6a0f: a9 b2       )2
    sta tempBlock+2                                                   ; 6a11: 85 58       ..
    ldy #1                                                            ; 6a13: a0 01        .
    ldx #1                                                            ; 6a15: a2 01       ".
    jsr textBCDtoSZ                                                   ; 6a17: 20 f9 84    .y.
    lda #0                                                            ; 6a1a: a9 00       ).
    sta tempBlock+1                                                   ; 6a1c: 85 57       ..
    lda #$b3 ; '3'                                                    ; 6a1e: a9 b3       )3
    sta tempBlock+2                                                   ; 6a20: 85 58       ..
    lda #$1e                                                          ; 6a22: a9 1e       ).
    sta tempBlock+10                                                  ; 6a24: 85 60       ..
    lda #$b8 ; '8'                                                    ; 6a26: a9 b8       )8
    sta tempBlock+11                                                  ; 6a28: 85 61       ..
    jsr textOut                                                       ; 6a2a: 20 3f 84    ...
; $6a2d referenced 1 time by $6a09
c6a2d
    dec updateHUD                                                     ; 6a2d: c6 8d       F.
    rts                                                               ; 6a2f: 60          .

; $6a30 referenced 3 times by $625e, $6e18, $6e3f
uiShowEditLabels
    ; On Entry:
    ;     tempBlock+12, tempBlock+14 and zVramH are inputs
    lda #2                                                            ; 6a30: a9 02       ).
    sta updateHUD                                                     ; 6a32: 85 8d       ..
    clc                                                               ; 6a34: 18          .
    lda lb2ad                                                         ; 6a35: ad ad b2    --2
    adc #$31                                                          ; 6a38: 69 31       ..
    sta lb2fc                                                         ; 6a3a: 8d fc b2    .|2
; $6a3d referenced 1 time by $6abd
c6a3d
    lda #$44                                                          ; 6a3d: a9 44       ).
    sta tempBlock+1                                                   ; 6a3f: 85 57       ..
    lda #$89                                                          ; 6a41: a9 89       ).
    sta tempBlock+2                                                   ; 6a43: 85 58       ..
    lda #5                                                            ; 6a45: a9 05       ).
    sta tempBlock+10                                                  ; 6a47: 85 60       ..
    lda #0                                                            ; 6a49: a9 00       ).
    sta tempBlock+11                                                  ; 6a4b: 85 61       ..
    jsr textOut                                                       ; 6a4d: 20 3f 84    ...
    lda #$fc ; '|'                                                    ; 6a50: a9 fc       )|
    sta tempBlock+1                                                   ; 6a52: 85 57       ..
    lda #$b2 ; '2'                                                    ; 6a54: a9 b2       )2
    sta tempBlock+2                                                   ; 6a56: 85 58       ..
    lda #$0c                                                          ; 6a58: a9 0c       ).
    sta tempBlock+10                                                  ; 6a5a: 85 60       ..
    lda #0                                                            ; 6a5c: a9 00       ).
    sta tempBlock+11                                                  ; 6a5e: 85 61       ..
    jsr textOut                                                       ; 6a60: 20 3f 84    ...
    lda #$4a                                                          ; 6a63: a9 4a       ).
    sta tempBlock+1                                                   ; 6a65: 85 57       ..
    lda #$89                                                          ; 6a67: a9 89       ).
    sta tempBlock+2                                                   ; 6a69: 85 58       ..
    lda #1                                                            ; 6a6b: a9 01       ).
    sta tempBlock+10                                                  ; 6a6d: 85 60       ..
    lda #$b8 ; '8'                                                    ; 6a6f: a9 b8       )8
    sta tempBlock+11                                                  ; 6a71: 85 61       ..
    jsr textOut                                                       ; 6a73: 20 3f 84    ...
    lda #$6b                                                          ; 6a76: a9 6b       ).
    sta tempBlock+1                                                   ; 6a78: 85 57       ..
    lda #$89                                                          ; 6a7a: a9 89       ).
    sta tempBlock+2                                                   ; 6a7c: 85 58       ..
    lda #$13                                                          ; 6a7e: a9 13       ).
    sta tempBlock+10                                                  ; 6a80: 85 60       ..
    lda #0                                                            ; 6a82: a9 00       ).
    sta tempBlock+11                                                  ; 6a84: 85 61       ..
    jsr textOut                                                       ; 6a86: 20 3f 84    ...
    lda tempBlock+16                                                  ; 6a89: a5 66       %.
    bne c6aa3                                                         ; 6a8b: d0 16       P.
    lda #$73                                                          ; 6a8d: a9 73       ).
    sta tempBlock+1                                                   ; 6a8f: 85 57       ..
    lda #$89                                                          ; 6a91: a9 89       ).
    sta tempBlock+2                                                   ; 6a93: 85 58       ..
    lda #$1a                                                          ; 6a95: a9 1a       ).
    sta tempBlock+10                                                  ; 6a97: 85 60       ..
    lda #0                                                            ; 6a99: a9 00       ).
    sta tempBlock+11                                                  ; 6a9b: 85 61       ..
    jsr textOut                                                       ; 6a9d: 20 3f 84    ...
    jmp c6ab6                                                         ; 6aa0: 4c b6 6a    .6.

; $6aa3 referenced 1 time by $6a8b
c6aa3
    lda #$7b                                                          ; 6aa3: a9 7b       ).
    sta tempBlock+1                                                   ; 6aa5: 85 57       ..
    lda #$89                                                          ; 6aa7: a9 89       ).
    sta tempBlock+2                                                   ; 6aa9: 85 58       ..
    lda #$1a                                                          ; 6aab: a9 1a       ).
    sta tempBlock+10                                                  ; 6aad: 85 60       ..
    lda #0                                                            ; 6aaf: a9 00       ).
    sta tempBlock+11                                                  ; 6ab1: 85 61       ..
    jsr textOut                                                       ; 6ab3: 20 3f 84    ...
; $6ab6 referenced 1 time by $6aa0
c6ab6
    jsr drawPresent                                                   ; 6ab6: 20 e7 79    .g.
    dec updateHUD                                                     ; 6ab9: c6 8d       F.
    beq return_7                                                      ; 6abb: f0 03       p.
    jmp c6a3d                                                         ; 6abd: 4c 3d 6a    ...

; $6ac0 referenced 1 time by $6abb
return_7
    rts                                                               ; 6ac0: 60          .

; $6ac1 referenced 1 time by $7630
uiCheckHighScore
    clc                                                               ; 6ac1: 18          .
    lda lb2aa                                                         ; 6ac2: ad aa b2    -*2
    adc lb2ab                                                         ; 6ac5: 6d ab b2    .+2
    adc lb2ac                                                         ; 6ac8: 6d ac b2    .,2
    bne c6ace                                                         ; 6acb: d0 01       P.
    rts                                                               ; 6acd: 60          .

; $6ace referenced 1 time by $6acb
c6ace
    lda #5                                                            ; 6ace: a9 05       ).
    sta tempBlock+16                                                  ; 6ad0: 85 66       ..
    ldx #$0e                                                          ; 6ad2: a2 0e       ".
; $6ad4 referenced 1 time by $6aec
loop_c6ad4
    ldy #2                                                            ; 6ad4: a0 02        .
; $6ad6 referenced 1 time by $6ae8
loop_c6ad6
    lda lb2aa,y                                                       ; 6ad6: b9 aa b2    9*2
    cmp lb2ca,x                                                       ; 6ad9: dd ca b2    ]J2
    bcc c6aee                                                         ; 6adc: 90 10       ..
    beq c6ae6                                                         ; 6ade: f0 06       p.
; $6ae0 referenced 1 time by $6ae2
loop_c6ae0
    dex                                                               ; 6ae0: ca          J
    dey                                                               ; 6ae1: 88          .
    bpl loop_c6ae0                                                    ; 6ae2: 10 fc       .|
    bmi c6aea                                                         ; 6ae4: 30 04       ..  ; ALWAYS branch

; $6ae6 referenced 1 time by $6ade
c6ae6
    dex                                                               ; 6ae6: ca          J
    dey                                                               ; 6ae7: 88          .
    bpl loop_c6ad6                                                    ; 6ae8: 10 ec       .l
; $6aea referenced 1 time by $6ae4
c6aea
    dec tempBlock+16                                                  ; 6aea: c6 66       F.
    bne loop_c6ad4                                                    ; 6aec: d0 e6       Pf
; $6aee referenced 1 time by $6adc
c6aee
    ldx #5                                                            ; 6aee: a2 05       ".
    cpx tempBlock+16                                                  ; 6af0: e4 66       d.
    bne c6af5                                                         ; 6af2: d0 01       P.
    rts                                                               ; 6af4: 60          .

; $6af5 referenced 1 time by $6af2
c6af5
    dex                                                               ; 6af5: ca          J   ; X=4
    cpx tempBlock+16                                                  ; 6af6: e4 66       d.
    beq c6afd                                                         ; 6af8: f0 03       p.
    jsr uiInsertHighScoreRow                                          ; 6afa: 20 17 6b    ...
; $6afd referenced 1 time by $6af8
c6afd
    lda tempBlock+16                                                  ; 6afd: a5 66       %.
    asl                                                               ; 6aff: 0a          .
    adc tempBlock+16                                                  ; 6b00: 65 66       ..
    adc #2                                                            ; 6b02: 69 02       ..
    tax                                                               ; 6b04: aa          *
    ; Copy 3 bytes of memory from lb2aa to lb2c8+X
    ldy #2                                                            ; 6b05: a0 02        .
; $6b07 referenced 1 time by $6b0f
loop_c6b07
    lda lb2aa,y                                                       ; 6b07: b9 aa b2    9*2
    sta lb2ca,x                                                       ; 6b0a: 9d ca b2    .J2
    dex                                                               ; 6b0d: ca          J
    dey                                                               ; 6b0e: 88          .
    bpl loop_c6b07                                                    ; 6b0f: 10 f6       .v
    jsr uiGetHighScoreName                                            ; 6b11: 20 50 6b    ...
    jmp saveHighScores                                                ; 6b14: 4c 8f 85    ...

; $6b17 referenced 1 time by $6afa
uiInsertHighScoreRow
    ; On Entry:
    ;     tempBlock+16 is an input
    lda #4                                                            ; 6b17: a9 04       ).
    sec                                                               ; 6b19: 38          .
    sbc tempBlock+16                                                  ; 6b1a: e5 66       e.
    sta tempBlock+17                                                  ; 6b1c: 85 67       ..
    asl                                                               ; 6b1e: 0a          .
    adc tempBlock+17                                                  ; 6b1f: 65 67       ..
    sta tempBlock+15                                                  ; 6b21: 85 65       ..
; $6b23 referenced 1 time by $6b23
loop_c6b23
    beq loop_c6b23                                                    ; 6b23: f0 fe       p~
    ldy #$0b                                                          ; 6b25: a0 0b        .
    ldx #$0e                                                          ; 6b27: a2 0e       ".
; $6b29 referenced 1 time by $6b33
loop_c6b29
    lda lb2ca,y                                                       ; 6b29: b9 ca b2    9J2
    sta lb2ca,x                                                       ; 6b2c: 9d ca b2    .J2
    dex                                                               ; 6b2f: ca          J
    dey                                                               ; 6b30: 88          .
    dec tempBlock+15                                                  ; 6b31: c6 65       F.
    bne loop_c6b29                                                    ; 6b33: d0 f4       Pt
    ; Set tempBlock+15 to (tempBlock+17) * 7
    lda tempBlock+17                                                  ; 6b35: a5 67       %.
    asl                                                               ; 6b37: 0a          .
    asl                                                               ; 6b38: 0a          .
    asl                                                               ; 6b39: 0a          .
    sec                                                               ; 6b3a: 38          .
    sbc tempBlock+17                                                  ; 6b3b: e5 67       e.
    sta tempBlock+15                                                  ; 6b3d: 85 65       ..
    ldy #$1b                                                          ; 6b3f: a0 1b        .
    ldx #$22                                                          ; 6b41: a2 22       ".
; $6b43 referenced 1 time by $6b4d
loop_c6b43
    lda lb2d9,y                                                       ; 6b43: b9 d9 b2    9Y2
    sta lb2d9,x                                                       ; 6b46: 9d d9 b2    .Y2
    dex                                                               ; 6b49: ca          J
    dey                                                               ; 6b4a: 88          .
    dec tempBlock+15                                                  ; 6b4b: c6 65       F.
    bne loop_c6b43                                                    ; 6b4d: d0 f4       Pt
    rts                                                               ; 6b4f: 60          .

; $6b50 referenced 1 time by $6b11
uiGetHighScoreName
    ; On Entry:
    ;     tempBlock+12, tempBlock+14, tempBlock+16 and zVramH are inputs
    jsr drawClearScreen                                               ; 6b50: 20 38 7e    ...
    clc                                                               ; 6b53: 18          .
    ldx tempBlock+16                                                  ; 6b54: a6 66       &.
    ; Set zWorldPtr to $b2d9 + the byte at lace5,X (16 bits)
    lda #$d9 ; 'Y'                                                    ; 6b56: a9 d9       )Y
    adc lace5,x                                                       ; 6b58: 7d e5 ac    .e,
    sta zWorldPtr                                                     ; 6b5b: 85 50       ..
    lda #0                                                            ; 6b5d: a9 00       ).
    adc #$b2 ; '2'                                                    ; 6b5f: 69 b2       .2
    sta zWorldPtr+1                                                   ; 6b61: 85 51       ..
    lda #$5f                                                          ; 6b63: a9 5f       ).
    ldx #6                                                            ; 6b65: a2 06       ".
    stx tempBlock+18                                                  ; 6b67: 86 68       ..
    ; Set 6 bytes of memory at (zWorldPtr) to 95
    ldy #0                                                            ; 6b69: a0 00        .
; $6b6b referenced 1 time by $6b6f
loop_c6b6b
    sta (zWorldPtr),y                                                 ; 6b6b: 91 50       ..  ; A=$5f
    iny                                                               ; 6b6d: c8          H
    dex                                                               ; 6b6e: ca          J
    bne loop_c6b6b                                                    ; 6b6f: d0 fa       Pz
    stx tempBlock+17                                                  ; 6b71: 86 67       ..  ; X=0
; $6b73 referenced 1 time by $6c00
c6b73
    lda #$4c                                                          ; 6b73: a9 4c       ).
    sta tempBlock+1                                                   ; 6b75: 85 57       ..
    lda #$8b                                                          ; 6b77: a9 8b       ).
    sta tempBlock+2                                                   ; 6b79: 85 58       ..
    lda #0                                                            ; 6b7b: a9 00       ).
    sta tempBlock+10                                                  ; 6b7d: 85 60       ..
    lda #$28                                                          ; 6b7f: a9 28       ).
    sta tempBlock+11                                                  ; 6b81: 85 61       ..
    jsr textOut                                                       ; 6b83: 20 3f 84    ...
    lda #$6d                                                          ; 6b86: a9 6d       ).
    sta tempBlock+1                                                   ; 6b88: 85 57       ..
    lda #$8b                                                          ; 6b8a: a9 8b       ).
    sta tempBlock+2                                                   ; 6b8c: 85 58       ..
    lda #$0a                                                          ; 6b8e: a9 0a       ).
    sta tempBlock+10                                                  ; 6b90: 85 60       ..
    lda #$30                                                          ; 6b92: a9 30       ).
    sta tempBlock+11                                                  ; 6b94: 85 61       ..
    jsr textOut                                                       ; 6b96: 20 3f 84    ...
    lda #$fe ; '~'                                                    ; 6b99: a9 fe       )~
    sta tempBlock+1                                                   ; 6b9b: 85 57       ..
    lda #$b2 ; '2'                                                    ; 6b9d: a9 b2       )2
    sta tempBlock+2                                                   ; 6b9f: 85 58       ..
    lda #$14                                                          ; 6ba1: a9 14       ).
    sta tempBlock+10                                                  ; 6ba3: 85 60       ..
    lda #$30                                                          ; 6ba5: a9 30       ).
    sta tempBlock+11                                                  ; 6ba7: 85 61       ..
    jsr textOut                                                       ; 6ba9: 20 3f 84    ...
    lda #$6d                                                          ; 6bac: a9 6d       ).
    sta tempBlock+1                                                   ; 6bae: 85 57       ..
    lda #$8b                                                          ; 6bb0: a9 8b       ).
    sta tempBlock+2                                                   ; 6bb2: 85 58       ..
    lda #$0a                                                          ; 6bb4: a9 0a       ).
    sta tempBlock+10                                                  ; 6bb6: 85 60       ..
    lda #$30                                                          ; 6bb8: a9 30       ).
    sta tempBlock+11                                                  ; 6bba: 85 61       ..
    jsr textOut                                                       ; 6bbc: 20 3f 84    ...
    lda #$78                                                          ; 6bbf: a9 78       ).
    sta tempBlock+1                                                   ; 6bc1: 85 57       ..
    lda #$8b                                                          ; 6bc3: a9 8b       ).
    sta tempBlock+2                                                   ; 6bc5: 85 58       ..
    lda #3                                                            ; 6bc7: a9 03       ).
    sta tempBlock+10                                                  ; 6bc9: 85 60       ..
    lda #$40                                                          ; 6bcb: a9 40       ).
    sta tempBlock+11                                                  ; 6bcd: 85 61       ..
    jsr textOut                                                       ; 6bcf: 20 3f 84    ...
    lda #$93                                                          ; 6bd2: a9 93       ).
    sta tempBlock+1                                                   ; 6bd4: 85 57       ..
    lda #$8b                                                          ; 6bd6: a9 8b       ).
    sta tempBlock+2                                                   ; 6bd8: 85 58       ..
    lda #4                                                            ; 6bda: a9 04       ).
    sta tempBlock+10                                                  ; 6bdc: 85 60       ..
    lda #$48                                                          ; 6bde: a9 48       ).
    sta tempBlock+11                                                  ; 6be0: 85 61       ..
    jsr textOut                                                       ; 6be2: 20 3f 84    ...
    lda zWorldPtr                                                     ; 6be5: a5 50       %.
    sta tempBlock+1                                                   ; 6be7: 85 57       ..
    lda zWorldPtr+1                                                   ; 6be9: a5 51       %.
    sta tempBlock+2                                                   ; 6beb: 85 58       ..
    lda #$0d                                                          ; 6bed: a9 0d       ).
    sta tempBlock+10                                                  ; 6bef: 85 60       ..
    lda #$58                                                          ; 6bf1: a9 58       ).
    sta tempBlock+11                                                  ; 6bf3: 85 61       ..
    jsr textOut                                                       ; 6bf5: 20 3f 84    ...
    jsr drawPresent                                                   ; 6bf8: 20 e7 79    .g.
    jsr uiGetUserText                                                 ; 6bfb: 20 97 6d    ...
    bcc c6c03                                                         ; 6bfe: 90 03       ..
    jmp c6b73                                                         ; 6c00: 4c 73 6b    ...

; $6c03 referenced 1 time by $6bfe
c6c03
    ldy tempBlock+17                                                  ; 6c03: a4 67       $.
    lda #0                                                            ; 6c05: a9 00       ).
    sta (zWorldPtr),y                                                 ; 6c07: 91 50       ..
    jsr drawClearScreen                                               ; 6c09: 20 38 7e    ...
    rts                                                               ; 6c0c: 60          .

; $6c0d referenced 3 times by $664e, $6e75, $6e8c
uiFileLoadSave
    ; On Entry:
    ;     A: 0 or 1
    ;     tempBlock+12, tempBlock+14 and zVramH are inputs
    sta tempBlock+15                                                  ; 6c0d: 85 65       ..
    jsr drawClearScreen                                               ; 6c0f: 20 38 7e    ...
    lda #<lb30c                                                       ; 6c12: a9 0c       ).
    sta zWorldPtr                                                     ; 6c14: 85 50       ..
    lda #>lb30c                                                       ; 6c16: a9 b3       )3
    sta zWorldPtr+1                                                   ; 6c18: 85 51       ..
    lda #$0c                                                          ; 6c1a: a9 0c       ).
    sta tempBlock+18                                                  ; 6c1c: 85 68       ..
    ldy #0                                                            ; 6c1e: a0 00        .
    sty KBDSTRB                                                       ; 6c20: 8c 10 c0    ..@ ; Clear the keyboard strobe
    sty lastInput                                                     ; 6c23: 84 92       ..
    sty tempBlock+16                                                  ; 6c25: 84 66       ..
    ; Search 256 bytes from lb30c for 0
; $6c27 referenced 1 time by $6c2c
loop_c6c27
    lda (zWorldPtr),y                                                 ; 6c27: b1 50       1.
    beq c6c2e                                                         ; 6c29: f0 03       p.
    iny                                                               ; 6c2b: c8          H
    bne loop_c6c27                                                    ; 6c2c: d0 f9       Py
; $6c2e referenced 1 time by $6c29
c6c2e
    sty tempBlock+17                                                  ; 6c2e: 84 67       ..
    lda #$5f                                                          ; 6c30: a9 5f       ).
; $6c32 referenced 1 time by $6c39
loop_c6c32
    cpy tempBlock+18                                                  ; 6c32: c4 68       D.
    bcs c6c3b                                                         ; 6c34: b0 05       0.
    sta (zWorldPtr),y                                                 ; 6c36: 91 50       ..  ; A=$5f
    iny                                                               ; 6c38: c8          H
    bne loop_c6c32                                                    ; 6c39: d0 f7       Pw
; $6c3b referenced 3 times by $6c34, $6ce6, $6cf6
c6c3b
    lda tempBlock+15                                                  ; 6c3b: a5 65       %.
    beq c6c68                                                         ; 6c3d: f0 29       p.
    lda #$ac ; ','                                                    ; 6c3f: a9 ac       ),
    sta tempBlock+1                                                   ; 6c41: 85 57       ..
    lda #$8b                                                          ; 6c43: a9 8b       ).
    sta tempBlock+2                                                   ; 6c45: 85 58       ..
    lda #$0c                                                          ; 6c47: a9 0c       ).
    sta tempBlock+10                                                  ; 6c49: 85 60       ..
    lda #$10                                                          ; 6c4b: a9 10       ).
    sta tempBlock+11                                                  ; 6c4d: 85 61       ..
    jsr textOut                                                       ; 6c4f: 20 3f 84    ...
    lda #$ca ; 'J'                                                    ; 6c52: a9 ca       )J
    sta tempBlock+1                                                   ; 6c54: 85 57       ..
    lda #$8b                                                          ; 6c56: a9 8b       ).
    sta tempBlock+2                                                   ; 6c58: 85 58       ..
    lda #9                                                            ; 6c5a: a9 09       ).
    sta tempBlock+10                                                  ; 6c5c: 85 60       ..
    lda #$40                                                          ; 6c5e: a9 40       ).
    sta tempBlock+11                                                  ; 6c60: 85 61       ..
    jsr textOut                                                       ; 6c62: 20 3f 84    ...
    jmp c6c8e                                                         ; 6c65: 4c 8e 6c    ...

; $6c68 referenced 1 time by $6c3d
c6c68
    lda #$b6 ; '6'                                                    ; 6c68: a9 b6       )6
    sta tempBlock+1                                                   ; 6c6a: 85 57       ..
    lda #$8b                                                          ; 6c6c: a9 8b       ).
    sta tempBlock+2                                                   ; 6c6e: 85 58       ..
    lda #$0c                                                          ; 6c70: a9 0c       ).
    sta tempBlock+10                                                  ; 6c72: 85 60       ..
    lda #$10                                                          ; 6c74: a9 10       ).
    sta tempBlock+11                                                  ; 6c76: 85 61       ..
    jsr textOut                                                       ; 6c78: 20 3f 84    ...
    lda #$cf ; 'O'                                                    ; 6c7b: a9 cf       )O
    sta tempBlock+1                                                   ; 6c7d: 85 57       ..
    lda #$8b                                                          ; 6c7f: a9 8b       ).
    sta tempBlock+2                                                   ; 6c81: 85 58       ..
    lda #9                                                            ; 6c83: a9 09       ).
    sta tempBlock+10                                                  ; 6c85: 85 60       ..
    lda #$40                                                          ; 6c87: a9 40       ).
    sta tempBlock+11                                                  ; 6c89: 85 61       ..
    jsr textOut                                                       ; 6c8b: 20 3f 84    ...
; $6c8e referenced 1 time by $6c65
c6c8e
    lda #$c0 ; '@'                                                    ; 6c8e: a9 c0       )@
    sta tempBlock+1                                                   ; 6c90: 85 57       ..
    lda #$8b                                                          ; 6c92: a9 8b       ).
    sta tempBlock+2                                                   ; 6c94: 85 58       ..
    lda #$0c                                                          ; 6c96: a9 0c       ).
    sta tempBlock+10                                                  ; 6c98: 85 60       ..
    lda #$18                                                          ; 6c9a: a9 18       ).
    sta tempBlock+11                                                  ; 6c9c: 85 61       ..
    jsr textOut                                                       ; 6c9e: 20 3f 84    ...
    lda #$d4 ; 'T'                                                    ; 6ca1: a9 d4       )T
    sta tempBlock+1                                                   ; 6ca3: 85 57       ..
    lda #$8b                                                          ; 6ca5: a9 8b       ).
    sta tempBlock+2                                                   ; 6ca7: 85 58       ..
    lda #$0e                                                          ; 6ca9: a9 0e       ).
    sta tempBlock+10                                                  ; 6cab: 85 60       ..
    lda #$40                                                          ; 6cad: a9 40       ).
    sta tempBlock+11                                                  ; 6caf: 85 61       ..
    jsr textOut                                                       ; 6cb1: 20 3f 84    ...
    lda #$df ; '_'                                                    ; 6cb4: a9 df       )_
    sta tempBlock+1                                                   ; 6cb6: 85 57       ..
    lda #$8b                                                          ; 6cb8: a9 8b       ).
    sta tempBlock+2                                                   ; 6cba: 85 58       ..
    lda #5                                                            ; 6cbc: a9 05       ).
    sta tempBlock+10                                                  ; 6cbe: 85 60       ..
    lda #$50                                                          ; 6cc0: a9 50       ).
    sta tempBlock+11                                                  ; 6cc2: 85 61       ..
    jsr textOut                                                       ; 6cc4: 20 3f 84    ...
    lda zWorldPtr                                                     ; 6cc7: a5 50       %.
    sta tempBlock+1                                                   ; 6cc9: 85 57       ..
    lda zWorldPtr+1                                                   ; 6ccb: a5 51       %.
    sta tempBlock+2                                                   ; 6ccd: 85 58       ..
    lda #$0b                                                          ; 6ccf: a9 0b       ).
    sta tempBlock+10                                                  ; 6cd1: 85 60       ..
    lda #$70                                                          ; 6cd3: a9 70       ).
    sta tempBlock+11                                                  ; 6cd5: 85 61       ..
    jsr textOut                                                       ; 6cd7: 20 3f 84    ...
    lda tempBlock+16                                                  ; 6cda: a5 66       %.
    bne c6cf9                                                         ; 6cdc: d0 1b       P.
    jsr drawPresent                                                   ; 6cde: 20 e7 79    .g.
    jsr uiGetUserText                                                 ; 6ce1: 20 97 6d    ...
    bcc c6ce9                                                         ; 6ce4: 90 03       ..
    jmp c6c3b                                                         ; 6ce6: 4c 3b 6c    ...

; $6ce9 referenced 1 time by $6ce4
c6ce9
    ldy tempBlock+17                                                  ; 6ce9: a4 67       $.
    lda #0                                                            ; 6ceb: a9 00       ).
    sta (zWorldPtr),y                                                 ; 6ced: 91 50       ..
    jsr setWorldFileName                                              ; 6cef: 20 da 85    .Z.
    lda #1                                                            ; 6cf2: a9 01       ).
    sta tempBlock+16                                                  ; 6cf4: 85 66       ..
    jmp c6c3b                                                         ; 6cf6: 4c 3b 6c    ...

; $6cf9 referenced 1 time by $6cdc
c6cf9
    lda tempBlock+15                                                  ; 6cf9: a5 65       %.
    beq c6d05                                                         ; 6cfb: f0 08       p.
    jsr loadWorld                                                     ; 6cfd: 20 78 85    ...
    bcs c6d20                                                         ; 6d00: b0 1e       0.
    jmp c6d0a                                                         ; 6d02: 4c 0a 6d    ...

; $6d05 referenced 1 time by $6cfb
c6d05
    jsr saveWorld                                                     ; 6d05: 20 61 85    ...
    bcs c6d20                                                         ; 6d08: b0 16       0.
; $6d0a referenced 1 time by $6d02
c6d0a
    lda #$f8 ; 'x'                                                    ; 6d0a: a9 f8       )x
    sta tempBlock+1                                                   ; 6d0c: 85 57       ..
    lda #$8b                                                          ; 6d0e: a9 8b       ).
    sta tempBlock+2                                                   ; 6d10: 85 58       ..
    lda #$0d                                                          ; 6d12: a9 0d       ).
    sta tempBlock+10                                                  ; 6d14: 85 60       ..
    lda #$90                                                          ; 6d16: a9 90       ).
    sta tempBlock+11                                                  ; 6d18: 85 61       ..
    jsr textOut                                                       ; 6d1a: 20 3f 84    ...
    jmp c6d8b                                                         ; 6d1d: 4c 8b 6d    ...

; $6d20 referenced 2 times by $6d00, $6d08
c6d20
    pha                                                               ; 6d20: 48          .
    lda #1                                                            ; 6d21: a9 01       ).
    sta tempBlock+1                                                   ; 6d23: 85 57       ..
    lda #$8c                                                          ; 6d25: a9 8c       ).
    sta tempBlock+2                                                   ; 6d27: 85 58       ..
    lda #1                                                            ; 6d29: a9 01       ).
    sta tempBlock+10                                                  ; 6d2b: 85 60       ..
    lda #$90                                                          ; 6d2d: a9 90       ).
    sta tempBlock+11                                                  ; 6d2f: 85 61       ..
    jsr textOut                                                       ; 6d31: 20 3f 84    ...
    lda #5                                                            ; 6d34: a9 05       ).
    sta tempBlock+1                                                   ; 6d36: 85 57       ..
    lda #$8c                                                          ; 6d38: a9 8c       ).
    sta tempBlock+2                                                   ; 6d3a: 85 58       ..
    lda #$0a                                                          ; 6d3c: a9 0a       ).
    sta tempBlock+10                                                  ; 6d3e: 85 60       ..
    lda #$90                                                          ; 6d40: a9 90       ).
    sta tempBlock+11                                                  ; 6d42: 85 61       ..
    jsr textOut                                                       ; 6d44: 20 3f 84    ...
    lda tempBlock+15                                                  ; 6d47: a5 65       %.
    beq c6d61                                                         ; 6d49: f0 16       p.
    lda #$ca ; 'J'                                                    ; 6d4b: a9 ca       )J
    sta tempBlock+1                                                   ; 6d4d: 85 57       ..
    lda #$8b                                                          ; 6d4f: a9 8b       ).
    sta tempBlock+2                                                   ; 6d51: 85 58       ..
    lda #5                                                            ; 6d53: a9 05       ).
    sta tempBlock+10                                                  ; 6d55: 85 60       ..
    lda #$90                                                          ; 6d57: a9 90       ).
    sta tempBlock+11                                                  ; 6d59: 85 61       ..
    jsr textOut                                                       ; 6d5b: 20 3f 84    ...
    jmp c6d74                                                         ; 6d5e: 4c 74 6d    ...

; $6d61 referenced 1 time by $6d49
c6d61
    lda #$cf ; 'O'                                                    ; 6d61: a9 cf       )O
    sta tempBlock+1                                                   ; 6d63: 85 57       ..
    lda #$8b                                                          ; 6d65: a9 8b       ).
    sta tempBlock+2                                                   ; 6d67: 85 58       ..
    lda #5                                                            ; 6d69: a9 05       ).
    sta tempBlock+10                                                  ; 6d6b: 85 60       ..
    lda #$90                                                          ; 6d6d: a9 90       ).
    sta tempBlock+11                                                  ; 6d6f: 85 61       ..
    jsr textOut                                                       ; 6d71: 20 3f 84    ...
; $6d74 referenced 1 time by $6d5e
c6d74
    pla                                                               ; 6d74: 68          .
    jsr toHex                                                         ; 6d75: 20 47 85    ...
    lda #$19                                                          ; 6d78: a9 19       ).
    sta tempBlock+1                                                   ; 6d7a: 85 57       ..
    lda #$b3 ; '3'                                                    ; 6d7c: a9 b3       )3
    sta tempBlock+2                                                   ; 6d7e: 85 58       ..
    lda #$1e                                                          ; 6d80: a9 1e       ).
    sta tempBlock+10                                                  ; 6d82: 85 60       ..
    lda #$90                                                          ; 6d84: a9 90       ).
    sta tempBlock+11                                                  ; 6d86: 85 61       ..
    jsr textOut                                                       ; 6d88: 20 3f 84    ...
; $6d8b referenced 1 time by $6d1d
c6d8b
    jsr drawPresent                                                   ; 6d8b: 20 e7 79    .g.
; $6d8e referenced 1 time by $6d91
loop_c6d8e
    jsr inputCheckForInput                                            ; 6d8e: 20 68 62    ...
    beq loop_c6d8e                                                    ; 6d91: f0 fb       p{
    jsr drawClearScreen                                               ; 6d93: 20 38 7e    ...
    rts                                                               ; 6d96: 60          .

; $6d97 referenced 2 times by $6bfb, $6ce1
uiGetUserText
    ; On Entry:
    ;     audioExplFrame, audioMask, Bit1Mask, Bit3Mask, Bit4Mask, Bit5Mask, Bit6Mask,
    ;     Bit7Mask, Bit8432Mask, Bit8Mask, tempBlock+17, tempBlock+18, zWorldPtr and
    ;     zWorldPtr+1 are inputs
    lda #0                                                            ; 6d97: a9 00       ).
    bit KBDSTRB                                                       ; 6d99: 2c 10 c0    ..@ ; Clear the keyboard strobe
; $6d9c referenced 7 times by $6da1, $6dbf, $6dc7, $6dcf, $6dd3, $6dd9, $6de3
c6d9c
    lda KBD                                                           ; 6d9c: ad 00 c0    -.@ ; Test for a key (bit 7 set if one has been pressed)
    bit Bit8Mask                                                      ; 6d9f: 24 73       ..
    beq c6d9c                                                         ; 6da1: f0 f9       py
    bit KBDSTRB                                                       ; 6da3: 2c 10 c0    ..@ ; Clear the keyboard strobe
    pha                                                               ; 6da6: 48          .
    lda #1                                                            ; 6da7: a9 01       ).
    sta audioFrame                                                    ; 6da9: 85 97       ..
    jsr serviceAudio                                                  ; 6dab: 20 03 60    ...
    pla                                                               ; 6dae: 68          .
    and #$7f                                                          ; 6daf: 29 7f       ..
    ; If A is $0d go to c6dee, if 8 go to c6de1, if $20 go to c6dd5
    cmp #$0d                                                          ; 6db1: c9 0d       I.
    beq c6dee                                                         ; 6db3: f0 39       p.
    cmp #8                                                            ; 6db5: c9 08       I.
    beq c6de1                                                         ; 6db7: f0 28       p.
    cmp #$20                                                          ; 6db9: c9 20       I.
    beq c6dd5                                                         ; 6dbb: f0 18       p.
    cmp #$30                                                          ; 6dbd: c9 30       I.
    bcc c6d9c                                                         ; 6dbf: 90 db       .[
    cmp #$3a                                                          ; 6dc1: c9 3a       I.
    bcc c6dd5                                                         ; 6dc3: 90 10       ..
    cmp #$41                                                          ; 6dc5: c9 41       I.
    bcc c6d9c                                                         ; 6dc7: 90 d3       .S
    cmp #$5b                                                          ; 6dc9: c9 5b       I.
    bcc c6dd5                                                         ; 6dcb: 90 08       ..
    cmp #$61                                                          ; 6dcd: c9 61       I.
    bcc c6d9c                                                         ; 6dcf: 90 cb       .K
    cmp #$7b                                                          ; 6dd1: c9 7b       I.
    bcs c6d9c                                                         ; 6dd3: b0 c7       0G
; $6dd5 referenced 3 times by $6dbb, $6dc3, $6dcb
c6dd5
    ldy tempBlock+17                                                  ; 6dd5: a4 67       $.
    cpy tempBlock+18                                                  ; 6dd7: c4 68       D.
    bcs c6d9c                                                         ; 6dd9: b0 c1       0A
    sta (zWorldPtr),y                                                 ; 6ddb: 91 50       ..
    inc tempBlock+17                                                  ; 6ddd: e6 67       f.
; $6ddf referenced 1 time by $6dec
loop_c6ddf
    sec                                                               ; 6ddf: 38          .
    rts                                                               ; 6de0: 60          .

; $6de1 referenced 1 time by $6db7
c6de1
    ldy tempBlock+17                                                  ; 6de1: a4 67       $.
    beq c6d9c                                                         ; 6de3: f0 b7       p7
    dec tempBlock+17                                                  ; 6de5: c6 67       F.
    dey                                                               ; 6de7: 88          .
    lda #$5f                                                          ; 6de8: a9 5f       ).
    sta (zWorldPtr),y                                                 ; 6dea: 91 50       ..
    bne loop_c6ddf                                                    ; 6dec: d0 f1       Pq  ; ALWAYS branch

; $6dee referenced 1 time by $6db3
c6dee
    clc                                                               ; 6dee: 18          .
    rts                                                               ; 6def: 60          .

; $6df0 referenced 3 times by $6642, $6e78, $6e8f
editLoop
    ; On Entry:
    ;     audioExplFrame, audioMask, Bit12Mask, Bit1Mask, Bit2Mask, Bit3Mask, Bit4Mask,
    ;     Bit5Mask, Bit6Mask, Bit7Mask, Bit8432Mask, Bit8Mask, monsterCnt, tempBlock+12
    ;     and zVramH are inputs
    jsr drawClearScreen                                               ; 6df0: 20 38 7e    ...
    jsr editInit                                                      ; 6df3: 20 2e 6f    ...
    jsr editLoadStage                                                 ; 6df6: 20 bb 70    .;.
    lda #2                                                            ; 6df9: a9 02       ).
    sta updateHUD                                                     ; 6dfb: 85 8d       ..
; $6dfd referenced 1 time by $6e1e
c6dfd
    jsr inputEdit                                                     ; 6dfd: 20 a1 61    .!.
    beq c6e0a                                                         ; 6e00: f0 08       p.
    jsr editHandleKeys                                                ; 6e02: 20 21 6e    ...
    lda pause                                                         ; 6e05: a5 93       %.
    beq c6e0a                                                         ; 6e07: f0 01       p.
    rts                                                               ; 6e09: 60          .

; $6e0a referenced 2 times by $6e00, $6e07
c6e0a
    clc                                                               ; 6e0a: 18          .
    jsr terrainShow                                                   ; 6e0b: 20 6b 77    ...
    jsr drawEnemies                                                   ; 6e0e: 20 d1 83    .Q.
    jsr editDrawCursor                                                ; 6e11: 20 76 6f    ...
    lda updateHUD                                                     ; 6e14: a5 8d       %.
    beq c6e1b                                                         ; 6e16: f0 03       p.
    jsr uiShowEditLabels                                              ; 6e18: 20 30 6a    ...
; $6e1b referenced 1 time by $6e16
c6e1b
    jsr drawPresent                                                   ; 6e1b: 20 e7 79    .g.
    jmp c6dfd                                                         ; 6e1e: 4c fd 6d    .}.

; $6e21 referenced 1 time by $6e02
editHandleKeys
    ; On Entry:
    ;     A: 1 to $ff
    ;     audioExplFrame, audioMask, Bit1Mask, Bit2Mask, Bit3Mask, Bit4Mask, Bit5Mask,
    ;     Bit6Mask, Bit7Mask, Bit8432Mask, dangerTickCount, dangerTickIdx, gameMode,
    ;     monsterCnt, tempBlock+12, tempBlock+14, terrainOrigin and zVramH are inputs
    cmp #$36                                                          ; 6e21: c9 36       I.
    bcs c6e42                                                         ; 6e23: b0 1d       0.
    cmp #$31                                                          ; 6e25: c9 31       I.
    bcc c6e42                                                         ; 6e27: 90 19       ..
    sbc #$31                                                          ; 6e29: e9 31       i.
    sta lb2ad                                                         ; 6e2b: 8d ad b2    .-2
    lda #1                                                            ; 6e2e: a9 01       ).
    sta audioFrame                                                    ; 6e30: 85 97       ..
    jsr serviceAudio                                                  ; 6e32: 20 03 60    ...
    lda #0                                                            ; 6e35: a9 00       ).
    sta bufferInsert                                                  ; 6e37: 85 86       ..
    jsr drawClearScreen                                               ; 6e39: 20 38 7e    ...
    jsr editLoadStage                                                 ; 6e3c: 20 bb 70    .;.
    jmp uiShowEditLabels                                              ; 6e3f: 4c 30 6a    ...

; $6e42 referenced 2 times by $6e23, $6e27
c6e42
    ; If A is $1b go to c6e46, if $43 or $63 go to c6e5a, if $53 or $73 go to c6e6c, if
    ; $4c or $6c go to c6e83, otherwise go to c6e92
    cmp #$1b                                                          ; 6e42: c9 1b       I.
    bne c6e52                                                         ; 6e44: d0 0c       P.
c6e46
    lda #1                                                            ; 6e46: a9 01       ).
    sta audioFrame                                                    ; 6e48: 85 97       ..
    jsr serviceAudio                                                  ; 6e4a: 20 03 60    ...
    lda #1                                                            ; 6e4d: a9 01       ).
    sta pause                                                         ; 6e4f: 85 93       ..
    rts                                                               ; 6e51: 60          .

; $6e52 referenced 1 time by $6e44
c6e52
    cmp #$63                                                          ; 6e52: c9 63       I.
    beq c6e5a                                                         ; 6e54: f0 04       p.
    cmp #$43                                                          ; 6e56: c9 43       I.
    bne c6e64                                                         ; 6e58: d0 0a       P.
; $6e5a referenced 1 time by $6e54
c6e5a
    lda #1                                                            ; 6e5a: a9 01       ).
    sta audioFrame                                                    ; 6e5c: 85 97       ..
    jsr serviceAudio                                                  ; 6e5e: 20 03 60    ...
    jmp uiShowEditHelp                                                ; 6e61: 4c 2a 67    ...

; $6e64 referenced 1 time by $6e58
c6e64
    cmp #$73                                                          ; 6e64: c9 73       I.
    beq c6e6c                                                         ; 6e66: f0 04       p.
    cmp #$53                                                          ; 6e68: c9 53       I.
    bne c6e7b                                                         ; 6e6a: d0 0f       P.
; $6e6c referenced 1 time by $6e66
c6e6c
    lda #1                                                            ; 6e6c: a9 01       ).
    sta audioFrame                                                    ; 6e6e: 85 97       ..
    jsr serviceAudio                                                  ; 6e70: 20 03 60    ...
    lda #0                                                            ; 6e73: a9 00       ).
    jsr uiFileLoadSave                                                ; 6e75: 20 0d 6c    ...
    jmp editLoop                                                      ; 6e78: 4c f0 6d    .p.

; $6e7b referenced 1 time by $6e6a
c6e7b
    cmp #$6c                                                          ; 6e7b: c9 6c       I.
    beq c6e83                                                         ; 6e7d: f0 04       p.
    cmp #$4c                                                          ; 6e7f: c9 4c       I.
    bne c6e92                                                         ; 6e81: d0 0f       P.
; $6e83 referenced 1 time by $6e7d
c6e83
    lda #1                                                            ; 6e83: a9 01       ).
    sta audioFrame                                                    ; 6e85: 85 97       ..
    jsr serviceAudio                                                  ; 6e87: 20 03 60    ...
    lda #1                                                            ; 6e8a: a9 01       ).
    jsr uiFileLoadSave                                                ; 6e8c: 20 0d 6c    ...
    jmp editLoop                                                      ; 6e8f: 4c f0 6d    .p.

; $6e92 referenced 1 time by $6e81
c6e92
    clc                                                               ; 6e92: 18          .
    rts                                                               ; 6e93: 60          .

; $6e94 referenced 1 time by $6244
editGameWorldRight
    ; On Entry:
    ;     Bit1Mask, Bit2Mask, Bit7Mask, bufferDraw, bufferInsert, dangerTickCount,
    ;     dangerTickIdx, gameMode, monsterCnt, terrainOrigin, zWorldPtr and zWorldPtr+1
    ;     are inputs
    lda lb2ad                                                         ; 6e94: ad ad b2    --2
    cmp #4                                                            ; 6e97: c9 04       I.
    bcc c6e9c                                                         ; 6e99: 90 01       ..
    rts                                                               ; 6e9b: 60          .

; $6e9c referenced 1 time by $6e99
c6e9c
    jsr gameWorldMove                                                 ; 6e9c: 20 38 74    ...
    lda zWorldPtr+1                                                   ; 6e9f: a5 51       %.
    sta tempBlock+15                                                  ; 6ea1: 85 65       ..
    ; Set tempBlock+14 to tempBlock+15:zWorldPtr - $c9 (16 bits)
    lda zWorldPtr                                                     ; 6ea3: a5 50       %.
    sec                                                               ; 6ea5: 38          .
    sbc #$c9 ; 'I'                                                    ; 6ea6: e9 c9       iI
    sta tempBlock+14                                                  ; 6ea8: 85 64       ..
    bcs c6eae                                                         ; 6eaa: b0 02       0.
    dec tempBlock+15                                                  ; 6eac: c6 65       F.
; $6eae referenced 1 time by $6eaa
c6eae
    ldy #2                                                            ; 6eae: a0 02        .
    lda (tempBlock+14),y                                              ; 6eb0: b1 64       1.
    bit Bit7Mask                                                      ; 6eb2: 24 72       ..
    beq c6ebd                                                         ; 6eb4: f0 07       p.
    inc lb2ad                                                         ; 6eb6: ee ad b2    n-2
    lda #2                                                            ; 6eb9: a9 02       ).
    sta updateHUD                                                     ; 6ebb: 85 8d       ..
; $6ebd referenced 1 time by $6eb4
c6ebd
    inc bufferDraw                                                    ; 6ebd: e6 87       f.
    rts                                                               ; 6ebf: 60          .

; $6ec0 referenced 1 time by $623b
editGameWorldLeft
    ; On Entry:
    ;     Bit2Mask, Bit7Mask, bufferDraw, bufferInsert, gameMode, zWorldPtr and
    ;     zWorldPtr+1 are inputs
    lda zWorldPtr+1                                                   ; 6ec0: a5 51       %.
    sta tempBlock+15                                                  ; 6ec2: 85 65       ..
    ; Set tempBlock+14 to tempBlock+15:zWorldPtr - $c9 (16 bits)
    lda zWorldPtr                                                     ; 6ec4: a5 50       %.
    sec                                                               ; 6ec6: 38          .
    sbc #$c9 ; 'I'                                                    ; 6ec7: e9 c9       iI
    sta tempBlock+14                                                  ; 6ec9: 85 64       ..
    bcs c6ecf                                                         ; 6ecb: b0 02       0.
    dec tempBlock+15                                                  ; 6ecd: c6 65       F.
; $6ecf referenced 1 time by $6ecb
c6ecf
    lda tempBlock+15                                                  ; 6ecf: a5 65       %.
    cmp #$8c                                                          ; 6ed1: c9 8c       I.
    beq c6ed8                                                         ; 6ed3: f0 03       p.
    bcs c6ee0                                                         ; 6ed5: b0 09       0.
; $6ed7 referenced 3 times by $6edc, $6ede, $6f29
return_8
    rts                                                               ; 6ed7: 60          .

; $6ed8 referenced 1 time by $6ed3
c6ed8
    lda tempBlock+14                                                  ; 6ed8: a5 64       %.
    cmp #$23                                                          ; 6eda: c9 23       I.
    bcc return_8                                                      ; 6edc: 90 f9       .y
    beq return_8                                                      ; 6ede: f0 f7       pw
; $6ee0 referenced 1 time by $6ed5
c6ee0
    ; Subtract 3 from zWorldPtr (16 bits)
    lda zWorldPtr                                                     ; 6ee0: a5 50       %.
    sec                                                               ; 6ee2: 38          .   ; Redundant instruction?
    sbc #3                                                            ; 6ee3: e9 03       i.
    sta zWorldPtr                                                     ; 6ee5: 85 50       ..
    bcs c6eeb                                                         ; 6ee7: b0 02       0.
    dec zWorldPtr+1                                                   ; 6ee9: c6 51       F.
; $6eeb referenced 1 time by $6ee7
c6eeb
    dec bufferDraw                                                    ; 6eeb: c6 87       F.
    dec bufferInsert                                                  ; 6eed: c6 86       F.
    clc                                                               ; 6eef: 18          .
    ldx bufferDraw                                                    ; 6ef0: a6 87       &.
    dex                                                               ; 6ef2: ca          J
    dex                                                               ; 6ef3: ca          J
    dex                                                               ; 6ef4: ca          J
    dex                                                               ; 6ef5: ca          J
    lda #0                                                            ; 6ef6: a9 00       ).
    sta lb522,x                                                       ; 6ef8: 9d 22 b5    ..5
    inx                                                               ; 6efb: e8          h
    ldy #0                                                            ; 6efc: a0 00        .
    lda (tempBlock+14),y                                              ; 6efe: b1 64       1.
    sta lb422,x                                                       ; 6f00: 9d 22 b4    ..4
    iny                                                               ; 6f03: c8          H   ; Y=1
    lda (tempBlock+14),y                                              ; 6f04: b1 64       1.
    sta lb322,x                                                       ; 6f06: 9d 22 b3    ..3
    ldy #2                                                            ; 6f09: a0 02        .
    lda (tempBlock+14),y                                              ; 6f0b: b1 64       1.
    bit Bit7Mask                                                      ; 6f0d: 24 72       ..
    beq c6f1a                                                         ; 6f0f: f0 09       p.
    pha                                                               ; 6f11: 48          .
    dec lb2ad                                                         ; 6f12: ce ad b2    N-2
    lda #2                                                            ; 6f15: a9 02       ).
    sta updateHUD                                                     ; 6f17: 85 8d       ..
    pla                                                               ; 6f19: 68          .
; $6f1a referenced 1 time by $6f0f
c6f1a
    bit Bit2Mask                                                      ; 6f1a: 24 6d       ..
    beq c6f21                                                         ; 6f1c: f0 03       p.
    jmp gameWorldFlag                                                 ; 6f1e: 4c 36 75    ...

; $6f21 referenced 1 time by $6f1c
c6f21
    inx                                                               ; 6f21: e8          h
    inx                                                               ; 6f22: e8          h
    ldy #8                                                            ; 6f23: a0 08        .
    lda (tempBlock+14),y                                              ; 6f25: b1 64       1.
    bit Bit1Mask                                                      ; 6f27: 24 6c       ..
    beq return_8                                                      ; 6f29: f0 ac       p,
    jmp gameWorldFlag                                                 ; 6f2b: 4c 36 75    ...

; $6f2e referenced 1 time by $6df3
editInit
    ; On Exit:
    ;     dangerTickCount: $c2
    ;     lastInput: $ff
    ;     playerShipX: $20
    ;     playerShipY: $5d
    lda #2                                                            ; 6f2e: a9 02       ).
    sta gameMode                                                      ; 6f30: 85 7b       ..
    lda #0                                                            ; 6f32: a9 00       ).
    sta tempBlock+16                                                  ; 6f34: 85 66       ..
    sta lb2ae                                                         ; 6f36: 8d ae b2    ..2
    sta terrainOrigin                                                 ; 6f39: 85 7e       ..
    sta zCollision                                                    ; 6f3b: 85 55       ..
    sta stopScrolling                                                 ; 6f3d: 85 7f       ..  ; A=0
    sta bufferInsert                                                  ; 6f3f: 85 86       ..
    sta dangerTickIdx                                                 ; 6f41: 85 8a       ..
    sta pause                                                         ; 6f43: 85 93       ..
    tax                                                               ; 6f45: aa          *   ; X=0 ; Technically not needed, given the existing callers
    ; Clear 1536 bytes of memory at lb322
; $6f46 referenced 1 time by $6f59
loop_c6f46
    sta lb422,x                                                       ; 6f46: 9d 22 b4    ..4 ; A=0
    sta lb322,x                                                       ; 6f49: 9d 22 b3    ..3
    sta lb522,x                                                       ; 6f4c: 9d 22 b5    ..5
    sta lb622,x                                                       ; 6f4f: 9d 22 b6    ..6
    sta lb822,x                                                       ; 6f52: 9d 22 b8    ..8
    sta lb722,x                                                       ; 6f55: 9d 22 b7    ..7
    dex                                                               ; 6f58: ca          J
    bne loop_c6f46                                                    ; 6f59: d0 eb       Pk
    ; Clear 5 bytes of memory at lb2af
    ldx #4                                                            ; 6f5b: a2 04       ".
; $6f5d referenced 1 time by $6f61
loop_c6f5d
    sta lb2af,x                                                       ; 6f5d: 9d af b2    ./2 ; A=0
    dex                                                               ; 6f60: ca          J
    bpl loop_c6f5d                                                    ; 6f61: 10 fa       .z
    lda #$ff                                                          ; 6f63: a9 ff       ).
    sta lastInput                                                     ; 6f65: 85 92       ..
    sta nextStage                                                     ; 6f67: 85 85       ..
    lda #$c2 ; 'B'                                                    ; 6f69: a9 c2       )B
    sta dangerTickCount                                               ; 6f6b: 85 89       ..
    lda #$20                                                          ; 6f6d: a9 20       ).
    sta playerShipX                                                   ; 6f6f: 85 7c       ..
    lda #$5d                                                          ; 6f71: a9 5d       ).
    sta playerShipY                                                   ; 6f73: 85 7d       ..
    rts                                                               ; 6f75: 60          .

; $6f76 referenced 1 time by $6e11
editDrawCursor
    ; On Entry:
    ;     playerShipX, tempBlock+12, tempBlock+14 and zVramH are inputs
    lda playerShipX                                                   ; 6f76: a5 7c       %.
    lsr                                                               ; 6f78: 4a          .
    sta tempBlock+15                                                  ; 6f79: 85 65       ..
    lda #$83                                                          ; 6f7b: a9 83       ).
    sta tempBlock+1                                                   ; 6f7d: 85 57       ..
    lda #$89                                                          ; 6f7f: a9 89       ).
    sta tempBlock+2                                                   ; 6f81: 85 58       ..
    lda tempBlock+15                                                  ; 6f83: a5 65       %.
    sta tempBlock+10                                                  ; 6f85: 85 60       ..
    lda #0                                                            ; 6f87: a9 00       ).
    sta tempBlock+11                                                  ; 6f89: 85 61       ..
    jsr textOut                                                       ; 6f8b: 20 3f 84    ...
    lda #$87                                                          ; 6f8e: a9 87       ).
    ldy #0                                                            ; 6f90: a0 00        .
    jsr setFont                                                       ; 6f92: 20 dc 84    .\.
    lda playerShipY                                                   ; 6f95: a5 7d       %.
    sec                                                               ; 6f97: 38          .
    sbc #2                                                            ; 6f98: e9 02       i.
    sta tempBlock+14                                                  ; 6f9a: 85 64       ..
    ldx backLayer                                                     ; 6f9c: a6 8f       &.
; $6f9e referenced 1 time by $6fc3
c6f9e
    ldy tempBlock+14                                                  ; 6f9e: a4 64       $.
    ; Set l6fb7 to lac23,Y:lab63,Y + lad95,X:tempBlock+15 (16 bits)
    lda lab63,y                                                       ; 6fa0: b9 63 ab    9.+
    clc                                                               ; 6fa3: 18          .
    adc tempBlock+15                                                  ; 6fa4: 65 65       ..
    sta l6fb7                                                         ; 6fa6: 8d b7 6f    .7.
    lda lac23,y                                                       ; 6fa9: b9 23 ac    9.,
    adc lad95,x                                                       ; 6fac: 7d 95 ad    ..-
    sta l6fb8                                                         ; 6faf: 8d b8 6f    .8.
    ldy tempBlock+6                                                   ; 6fb2: a4 5c       $.
    lda (tempBlock+4),y                                               ; 6fb4: b1 5a       1.
c6fb6
l6fb7 equ c6fb6+1
l6fb8 equ c6fb6+2
    sta lffff                                                         ; 6fb6: 8d ff ff    ...
; $6fb7 referenced 1 time by $6fa6
; $6fb8 referenced 1 time by $6faf
    cpy #5                                                            ; 6fb9: c0 05       @.
    bcs return_9                                                      ; 6fbb: b0 08       0.
    inc tempBlock+6                                                   ; 6fbd: e6 5c       f.
    inc tempBlock+6                                                   ; 6fbf: e6 5c       f.
    inc tempBlock+14                                                  ; 6fc1: e6 64       f.
    bne c6f9e                                                         ; 6fc3: d0 d9       PY
; $6fc5 referenced 1 time by $6fbb
return_9
    rts                                                               ; 6fc5: 60          .

; $6fc6 referenced 1 time by $61f0
editSetTerrainBottom
    ; On Entry:
    ;     Bit12Mask, bufferDraw, playerShipX, playerShipY, zWorldPtr and zWorldPtr+1
    ;     are inputs
    lda zWorldPtr+1                                                   ; 6fc6: a5 51       %.
    sta tempBlock+5                                                   ; 6fc8: 85 5b       ..
    ; Set tempBlock+4 to tempBlock+5:zWorldPtr - $60 (16 bits)
    lda zWorldPtr                                                     ; 6fca: a5 50       %.
    sec                                                               ; 6fcc: 38          .
    sbc #$60                                                          ; 6fcd: e9 60       i.
    sta tempBlock+4                                                   ; 6fcf: 85 5a       ..
    bcs c6fd5                                                         ; 6fd1: b0 02       0.
    dec tempBlock+5                                                   ; 6fd3: c6 5b       F.
; $6fd5 referenced 1 time by $6fd1
c6fd5
    ldy #3                                                            ; 6fd5: a0 03        .
    lda playerShipY                                                   ; 6fd7: a5 7d       %.
    sta (tempBlock+4),y                                               ; 6fd9: 91 5a       ..
    lda bufferDraw                                                    ; 6fdb: a5 87       %.
    clc                                                               ; 6fdd: 18          .
    adc playerShipX                                                   ; 6fde: 65 7c       ..
    tax                                                               ; 6fe0: aa          *
    lda playerShipY                                                   ; 6fe1: a5 7d       %.
    sta lb422,x                                                       ; 6fe3: 9d 22 b4    ..4
    lda lb522,x                                                       ; 6fe6: bd 22 b5    =.5
    beq return_10                                                     ; 6fe9: f0 22       p.
    bit Bit12Mask                                                     ; 6feb: 24 74       ..
    beq return_10                                                     ; 6fed: f0 1e       p.
    ldy #2                                                            ; 6fef: a0 02        .
    and #$0e                                                          ; 6ff1: 29 0e       ..
    lsr                                                               ; 6ff3: 4a          .
    lsr                                                               ; 6ff4: 4a          .
    bcc c6ff9                                                         ; 6ff5: 90 02       ..
    ldy #4                                                            ; 6ff7: a0 04        .
; $6ff9 referenced 1 time by $6ff5
c6ff9
    sta tempBlock+3                                                   ; 6ff9: 85 59       ..
    txa                                                               ; 6ffb: 8a          .
    sec                                                               ; 6ffc: 38          .
    sbc tempBlock+3                                                   ; 6ffd: e5 59       e.
    tax                                                               ; 6fff: aa          *
    lda lb422,x                                                       ; 7000: bd 22 b4    =.4
    sec                                                               ; 7003: 38          .
    sbc #1                                                            ; 7004: e9 01       i.
    ; Set Y bytes of memory at lb622+X to A
; $7006 referenced 1 time by $700b
loop_c7006
    sta lb622,x                                                       ; 7006: 9d 22 b6    ..6
    inx                                                               ; 7009: e8          h
    dey                                                               ; 700a: 88          .
    bne loop_c7006                                                    ; 700b: d0 f9       Py
; $700d referenced 2 times by $6fe9, $6fed
return_10
    rts                                                               ; 700d: 60          .

; $700e referenced 1 time by $620e
editSetTerrainTop
    ; On Entry:
    ;     bufferDraw, playerShipX, playerShipY, zWorldPtr and zWorldPtr+1 are inputs
    lda zWorldPtr+1                                                   ; 700e: a5 51       %.
    sta tempBlock+5                                                   ; 7010: 85 5b       ..
    ; Set tempBlock+4 to tempBlock+5:zWorldPtr - $60 (16 bits)
    lda zWorldPtr                                                     ; 7012: a5 50       %.
    sec                                                               ; 7014: 38          .
    sbc #$60                                                          ; 7015: e9 60       i.
    sta tempBlock+4                                                   ; 7017: 85 5a       ..
    bcs c701d                                                         ; 7019: b0 02       0.
    dec tempBlock+5                                                   ; 701b: c6 5b       F.
; $701d referenced 1 time by $7019
c701d
    ldy #4                                                            ; 701d: a0 04        .
    lda playerShipY                                                   ; 701f: a5 7d       %.
    sta (tempBlock+4),y                                               ; 7021: 91 5a       ..
    lda bufferDraw                                                    ; 7023: a5 87       %.
    clc                                                               ; 7025: 18          .
    adc playerShipX                                                   ; 7026: 65 7c       ..
    tax                                                               ; 7028: aa          *
    lda playerShipY                                                   ; 7029: a5 7d       %.
    sta lb322,x                                                       ; 702b: 9d 22 b3    ..3
    rts                                                               ; 702e: 60          .

; $702f referenced 2 times by $707d, $709e
editPreSetEnemy
    ; On Entry:
    ;     tempBlock+3: 2 or 4
    ;     audioFrame, Bit1Mask, Bit2Mask, bufferDraw, zWorldPtr and zWorldPtr+1 are
    ;     inputs
    lda zWorldPtr+1                                                   ; 702f: a5 51       %.
    sta tempBlock+6                                                   ; 7031: 85 5c       ..
    ; Set tempBlock+5 to tempBlock+6:zWorldPtr - $66 (16 bits)
    lda zWorldPtr                                                     ; 7033: a5 50       %.
    sec                                                               ; 7035: 38          .
    sbc #$66                                                          ; 7036: e9 66       i.
    sta tempBlock+5                                                   ; 7038: 85 5b       ..
    bcs c703e                                                         ; 703a: b0 02       0.
    dec tempBlock+6                                                   ; 703c: c6 5c       F.
; $703e referenced 1 time by $703a
c703e
    lda #3                                                            ; 703e: a9 03       ).
    clc                                                               ; 7040: 18          .
    adc tempBlock+3                                                   ; 7041: 65 59       ..
    tax                                                               ; 7043: aa          *
    ldy #2                                                            ; 7044: a0 02        .
; $7046 referenced 1 time by $7054
loop_c7046
    lda (tempBlock+5),y                                               ; 7046: b1 5b       1.
    bit Bit2Mask                                                      ; 7048: 24 6d       ..
    beq c7050                                                         ; 704a: f0 04       p.
    and #$fc ; '|'                                                    ; 704c: 29 fc       .|
    sta (tempBlock+5),y                                               ; 704e: 91 5b       ..
; $7050 referenced 1 time by $704a
c7050
    iny                                                               ; 7050: c8          H
    iny                                                               ; 7051: c8          H
    iny                                                               ; 7052: c8          H
    dex                                                               ; 7053: ca          J
    bne loop_c7046                                                    ; 7054: d0 f0       Pp
    lda #1                                                            ; 7056: a9 01       ).
    clc                                                               ; 7058: 18          .
    adc tempBlock+3                                                   ; 7059: 65 59       ..
    tax                                                               ; 705b: aa          *
    ldy #8                                                            ; 705c: a0 08        .
; $705e referenced 1 time by $706c
loop_c705e
    lda (tempBlock+5),y                                               ; 705e: b1 5b       1.
    bit Bit1Mask                                                      ; 7060: 24 6c       ..
    beq c7068                                                         ; 7062: f0 04       p.
    and #$fc ; '|'                                                    ; 7064: 29 fc       .|
    sta (tempBlock+5),y                                               ; 7066: 91 5b       ..
; $7068 referenced 1 time by $7062
c7068
    iny                                                               ; 7068: c8          H
    iny                                                               ; 7069: c8          H
    iny                                                               ; 706a: c8          H
    dex                                                               ; 706b: ca          J
    bne loop_c705e                                                    ; 706c: d0 f0       Pp
    lda #$20                                                          ; 706e: a9 20       ).
    clc                                                               ; 7070: 18          .
    adc bufferDraw                                                    ; 7071: 65 87       ..
    sta zEnemyCol                                                     ; 7073: 85 54       ..
    jsr gameKillEnemy                                                 ; 7075: 20 bc 76    .<.
    rts                                                               ; 7078: 60          .

; $7079 referenced 1 time by $61f6
editSetRadar
    ; On Entry:
    ;     audioFrame, Bit1Mask, Bit2Mask, bufferDraw, zWorldPtr and zWorldPtr+1 are
    ;     inputs
    lda #4                                                            ; 7079: a9 04       ).
    sta tempBlock+3                                                   ; 707b: 85 59       ..
    jsr editPreSetEnemy                                               ; 707d: 20 2f 70    ...
    lda enemyHitType                                                  ; 7080: a5 91       %.
    bmi c7085                                                         ; 7082: 30 01       ..
    rts                                                               ; 7084: 60          .

; $7085 referenced 1 time by $7082
c7085
    ldy #$0b                                                          ; 7085: a0 0b        .
    lda #2                                                            ; 7087: a9 02       ).
    ora (tempBlock+5),y                                               ; 7089: 11 5b       ..
    sta (tempBlock+5),y                                               ; 708b: 91 5b       ..
    lda bufferDraw                                                    ; 708d: a5 87       %.
    clc                                                               ; 708f: 18          .   ; Redundant instruction?
    adc #$20                                                          ; 7090: 69 20       ..
    tax                                                               ; 7092: aa          *
    clc                                                               ; 7093: 18          .
    lda #2                                                            ; 7094: a9 02       ).
    jsr gameWorldFlag                                                 ; 7096: 20 36 75    ...
    rts                                                               ; 7099: 60          .

; $709a referenced 1 time by $6214
editSetMissile
    ; On Entry:
    ;     audioFrame, Bit1Mask, Bit2Mask, bufferDraw, zWorldPtr and zWorldPtr+1 are
    ;     inputs
    lda #2                                                            ; 709a: a9 02       ).
    sta tempBlock+3                                                   ; 709c: 85 59       ..
    jsr editPreSetEnemy                                               ; 709e: 20 2f 70    ...
    lda enemyHitType                                                  ; 70a1: a5 91       %.
    bmi c70a6                                                         ; 70a3: 30 01       ..
    rts                                                               ; 70a5: 60          .

; $70a6 referenced 1 time by $70a3
c70a6
    ldy #$0b                                                          ; 70a6: a0 0b        .
    lda #1                                                            ; 70a8: a9 01       ).
    ora (tempBlock+5),y                                               ; 70aa: 11 5b       ..
    sta (tempBlock+5),y                                               ; 70ac: 91 5b       ..
    lda bufferDraw                                                    ; 70ae: a5 87       %.
    clc                                                               ; 70b0: 18          .   ; Redundant instruction?
    adc #$20                                                          ; 70b1: 69 20       ..
    tax                                                               ; 70b3: aa          *
    clc                                                               ; 70b4: 18          .
    lda #1                                                            ; 70b5: a9 01       ).
    jsr gameWorldFlag                                                 ; 70b7: 20 36 75    ...
    rts                                                               ; 70ba: 60          .

; $70bb referenced 2 times by $6df6, $6e3c
editLoadStage
    ; On Entry:
    ;     Bit1Mask, Bit2Mask, Bit7Mask, bufferInsert, dangerTickCount, dangerTickIdx,
    ;     gameMode, monsterCnt and terrainOrigin are inputs
    ; On Exit:
    ;     bufferDraw: 4
    jsr gameFindStage                                                 ; 70bb: 20 ab 74    .+.
    lda #$42                                                          ; 70be: a9 42       ).
    sta tempBlock+1                                                   ; 70c0: 85 57       ..
    ; Call gameWorldMove 67 times
; $70c2 referenced 1 time by $70c7
loop_c70c2
    jsr gameWorldMove                                                 ; 70c2: 20 38 74    ...
    dec tempBlock+1                                                   ; 70c5: c6 57       F.
    bpl loop_c70c2                                                    ; 70c7: 10 f9       .y
    lda #4                                                            ; 70c9: a9 04       ).
    sta bufferDraw                                                    ; 70cb: 85 87       ..
    rts                                                               ; 70cd: 60          .

; $70ce referenced 2 times by $6636, $66f4
gamePlay
    jsr gameInit                                                      ; 70ce: 20 6d 71    ...
; $70d1 referenced 2 times by $7164, $716a
c70d1
    lda lb2a9                                                         ; 70d1: ad a9 b2    -)2
    bne c70d7                                                         ; 70d4: d0 01       P.
    rts                                                               ; 70d6: 60          .

; $70d7 referenced 1 time by $70d4
c70d7
    jsr gameLevelInit                                                 ; 70d7: 20 a0 71    . .
    jsr gameShowPlayer                                                ; 70da: 20 04 72    ...
    jsr uiShowGameLabels                                              ; 70dd: 20 3f 69    ...
; $70e0 referenced 1 time by $70f3
loop_c70e0
    jsr drawPresent                                                   ; 70e0: 20 e7 79    .g.
    jsr gameWorldMove                                                 ; 70e3: 20 38 74    ...
    jsr gameWorldMove                                                 ; 70e6: 20 38 74    ...
    jsr terrainShow                                                   ; 70e9: 20 6b 77    ...
    jsr drawEnemies                                                   ; 70ec: 20 d1 83    .Q.
    dec terrainOrigin                                                 ; 70ef: c6 7e       F.
    dec terrainOrigin                                                 ; 70f1: c6 7e       F.
    bpl loop_c70e0                                                    ; 70f3: 10 eb       .k
    inc terrainOrigin                                                 ; 70f5: e6 7e       f.
    jsr gamePlaceShip                                                 ; 70f7: 20 4d 72    ...
    jsr drawPlayer                                                    ; 70fa: 20 cc 7f    .L.
    jsr drawPresent                                                   ; 70fd: 20 e7 79    .g.
    bit KBDSTRB                                                       ; 7100: 2c 10 c0    ..@ ; Clear the keyboard strobe
    lda #$40                                                          ; 7103: a9 40       ).
    sta tempBlock+20                                                  ; 7105: 85 6a       ..
    ldx #0                                                            ; 7107: a2 00       ".
    ; Wait for 1315391 cycles
; $7109 referenced 1 time by $7113
loop_c7109
    ldy #$10                                                          ; 7109: a0 10        .
; $710b referenced 2 times by $710c, $710f
c710b
    dex                                                               ; 710b: ca          J
    bne c710b                                                         ; 710c: d0 fd       P}
    dey                                                               ; 710e: 88          .
    bne c710b                                                         ; 710f: d0 fa       Pz
    dec tempBlock+20                                                  ; 7111: c6 6a       F.
    bne loop_c7109                                                    ; 7113: d0 f4       Pt
; $7115 referenced 1 time by $715b
c7115
    jsr inputGame                                                     ; 7115: 20 d4 60    .T.
    cmp #$9b                                                          ; 7118: c9 9b       I.
    bne c711d                                                         ; 711a: d0 01       P.
    rts                                                               ; 711c: 60          .

; $711d referenced 2 times by $711a, $715f
c711d
    lda playerDead                                                    ; 711d: a5 80       %.
    bne c7129                                                         ; 711f: d0 08       P.
    jsr gameWorldMove                                                 ; 7121: 20 38 74    ...
    inc bufferDraw                                                    ; 7124: e6 87       f.
    jsr gameCheckStage                                                ; 7126: 20 8a 72    ...
; $7129 referenced 1 time by $711f
c7129
    lda flipFlop                                                      ; 7129: a5 8e       %.
    eor #1                                                            ; 712b: 49 01       ..
    sta flipFlop                                                      ; 712d: 85 8e       ..
    jsr gameAI                                                        ; 712f: 20 c5 72    .E.
    dec bulletIndex                                                   ; 7132: c6 88       F.
    dec bulletIndex                                                   ; 7134: c6 88       F.
    jsr terrainShow                                                   ; 7136: 20 6b 77    ...
    jsr drawEnemies                                                   ; 7139: 20 d1 83    .Q.
    jsr drawPlayer                                                    ; 713c: 20 cc 7f    .L.
    jsr drawBullets                                                   ; 713f: 20 85 82    ...
    jsr drawBombs                                                     ; 7142: 20 df 81    ._.
    jsr drawExplosions                                                ; 7145: 20 57 83    ...
    lda updateHUD                                                     ; 7148: a5 8d       %.
    beq c714f                                                         ; 714a: f0 03       p.
    jsr uiUpdateGameHud                                               ; 714c: 20 b6 69    .6.
; $714f referenced 1 time by $714a
c714f
    jsr drawPresent                                                   ; 714f: 20 e7 79    .g.
    lda victory                                                       ; 7152: a5 84       %.
    bne c7167                                                         ; 7154: d0 11       P.
    jsr serviceAudio                                                  ; 7156: 20 03 60    ...
    lda playerDead                                                    ; 7159: a5 80       %.
    beq c7115                                                         ; 715b: f0 b8       p8
    dec playerDead                                                    ; 715d: c6 80       F.
    bne c711d                                                         ; 715f: d0 bc       P<
    jsr gameNextPlayer                                                ; 7161: 20 09 76    ...
    jmp c70d1                                                         ; 7164: 4c d1 70    .Q.

; $7167 referenced 1 time by $7154
c7167
    jsr gameWinSequence                                               ; 7167: 20 7e 76    ...
    jmp c70d1                                                         ; 716a: 4c d1 70    .Q.

; $716d referenced 1 time by $70ce
gameInit
    jsr drawClearScreen                                               ; 716d: 20 38 7e    ...
    lda #5                                                            ; 7170: a9 05       ).
    sta lb2a9                                                         ; 7172: 8d a9 b2    .)2
    lda #0                                                            ; 7175: a9 00       ).
    sta lb2ae                                                         ; 7177: 8d ae b2    ..2
    sta activePlayer                                                  ; 717a: 85 7a       ..
    sta lb2aa                                                         ; 717c: 8d aa b2    .*2
    sta lb2ab                                                         ; 717f: 8d ab b2    .+2
    sta lb2ac                                                         ; 7182: 8d ac b2    .,2 ; A=0
    ; Clear 5 bytes of memory at lb2af
    ldx #4                                                            ; 7185: a2 04       ".
; $7187 referenced 1 time by $718b
loop_c7187
    sta lb2af,x                                                       ; 7187: 9d af b2    ./2 ; A=0
    dex                                                               ; 718a: ca          J
    bpl loop_c7187                                                    ; 718b: 10 fa       .z
    lda #4                                                            ; 718d: a9 04       ).
    sta monsterCnt                                                    ; 718f: 85 81       ..
    ldx #3                                                            ; 7191: a2 03       ".
    sta lb2af,x                                                       ; 7193: 9d af b2    ./2
    ldy #0                                                            ; 7196: a0 00        .
    jsr gameStatsToPlayer                                             ; 7198: 20 56 76    ...
    ldy #1                                                            ; 719b: a0 01        .
    jmp gameStatsToPlayer                                             ; 719d: 4c 56 76    ...

; $71a0 referenced 1 time by $70d7
gameLevelInit
    ; On Entry:
    ;     Bit1Mask, Bit2Mask, Bit7Mask, gameMode and monsterCnt are inputs
    lda #0                                                            ; 71a0: a9 00       ).
    sta victory                                                       ; 71a2: 85 84       ..
    sta playerDead                                                    ; 71a4: 85 80       ..
    sta zCollision                                                    ; 71a6: 85 55       ..
    sta stopScrolling                                                 ; 71a8: 85 7f       ..
    sta bufferInsert                                                  ; 71aa: 85 86       ..  ; A=0
    sta dangerTickIdx                                                 ; 71ac: 85 8a       ..
    sta moveHorz                                                      ; 71ae: 85 8b       ..
    sta moveVert                                                      ; 71b0: 85 8c       ..
    sta flipFlop                                                      ; 71b2: 85 8e       ..
    sta pause                                                         ; 71b4: 85 93       ..
    sta fireCoolDown                                                  ; 71b6: 85 94       ..
    tax                                                               ; 71b8: aa          *   ; X=0
    ; Clear 1536 bytes of memory at lb322
; $71b9 referenced 1 time by $71cc
loop_c71b9
    sta lb422,x                                                       ; 71b9: 9d 22 b4    ..4 ; A=0
    sta lb322,x                                                       ; 71bc: 9d 22 b3    ..3
    sta lb522,x                                                       ; 71bf: 9d 22 b5    ..5
    sta lb622,x                                                       ; 71c2: 9d 22 b6    ..6
    sta lb822,x                                                       ; 71c5: 9d 22 b8    ..8
    sta lb722,x                                                       ; 71c8: 9d 22 b7    ..7
    dex                                                               ; 71cb: ca          J
    bne loop_c71b9                                                    ; 71cc: d0 eb       Pk
    ; Clear 6 bytes of memory at lb31c
    ldx #5                                                            ; 71ce: a2 05       ".
; $71d0 referenced 1 time by $71d4
loop_c71d0
    sta lb31c,x                                                       ; 71d0: 9d 1c b3    ..3 ; A=0
    dex                                                               ; 71d3: ca          J
    bpl loop_c71d0                                                    ; 71d4: 10 fa       .z
    lda #$3f                                                          ; 71d6: a9 3f       ).
    sta terrainOrigin                                                 ; 71d8: 85 7e       ..
    lda #2                                                            ; 71da: a9 02       ).
    sta audioFrame                                                    ; 71dc: 85 97       ..
    lda #$ff                                                          ; 71de: a9 ff       ).
    sta lastInput                                                     ; 71e0: 85 92       ..
    sta nextStage                                                     ; 71e2: 85 85       ..
    lda #$c2 ; 'B'                                                    ; 71e4: a9 c2       )B
    sta dangerTickCount                                               ; 71e6: 85 89       ..
    ldx #$0f                                                          ; 71e8: a2 0f       ".
; $71ea referenced 1 time by $71f5
loop_c71ea
    lda lb2fc,x                                                       ; 71ea: bd fc b2    =|2
    beq c71f4                                                         ; 71ed: f0 05       p.
    lda #$20                                                          ; 71ef: a9 20       ).
    sta lb2fc,x                                                       ; 71f1: 9d fc b2    .|2
; $71f4 referenced 1 time by $71ed
c71f4
    dex                                                               ; 71f4: ca          J
    bpl loop_c71ea                                                    ; 71f5: 10 f3       .s
    jsr gameFindStage                                                 ; 71f7: 20 ab 74    .+.
    jsr gameWorldMove                                                 ; 71fa: 20 38 74    ...
    lda bufferInsert                                                  ; 71fd: a5 86       %.
    sta bufferDraw                                                    ; 71ff: 85 87       ..
    inc bufferDraw                                                    ; 7201: e6 87       f.
    rts                                                               ; 7203: 60          .

; $7204 referenced 1 time by $70da
gameShowPlayer
    ; On Entry:
    ;     tempBlock+12, tempBlock+14 and zVramH are inputs
    jsr drawClearScreen                                               ; 7204: 20 38 7e    ...
    lda #$d2 ; 'R'                                                    ; 7207: a9 d2       )R
    sta tempBlock+1                                                   ; 7209: 85 57       ..
    lda #$86                                                          ; 720b: a9 86       ).
    sta tempBlock+2                                                   ; 720d: 85 58       ..
    lda #8                                                            ; 720f: a9 08       ).
    sta tempBlock+10                                                  ; 7211: 85 60       ..
    lda #$40                                                          ; 7213: a9 40       ).
    sta tempBlock+11                                                  ; 7215: 85 61       ..
    jsr textOut                                                       ; 7217: 20 3f 84    ...
    lda activePlayer                                                  ; 721a: a5 7a       %.
    clc                                                               ; 721c: 18          .
    adc #$31                                                          ; 721d: 69 31       ..
    sta lb2fe                                                         ; 721f: 8d fe b2    .~2
    lda #$fe ; '~'                                                    ; 7222: a9 fe       )~
    sta tempBlock+1                                                   ; 7224: 85 57       ..
    lda #$b2 ; '2'                                                    ; 7226: a9 b2       )2
    sta tempBlock+2                                                   ; 7228: 85 58       ..
    lda #$17                                                          ; 722a: a9 17       ).
    sta tempBlock+10                                                  ; 722c: 85 60       ..
    lda #$40                                                          ; 722e: a9 40       ).
    sta tempBlock+11                                                  ; 7230: 85 61       ..
    jsr textOut                                                       ; 7232: 20 3f 84    ...
    jsr drawPresent                                                   ; 7235: 20 e7 79    .g.
    lda #$40                                                          ; 7238: a9 40       ).
    sta tempBlock+20                                                  ; 723a: 85 6a       ..
    ldx #0                                                            ; 723c: a2 00       ".
    ; Wait for 1315391 cycles
; $723e referenced 1 time by $7248
loop_c723e
    ldy #$10                                                          ; 723e: a0 10        .
; $7240 referenced 2 times by $7241, $7244
c7240
    dex                                                               ; 7240: ca          J
    bne c7240                                                         ; 7241: d0 fd       P}
    dey                                                               ; 7243: 88          .
    bne c7240                                                         ; 7244: d0 fa       Pz
    dec tempBlock+20                                                  ; 7246: c6 6a       F.
    bne loop_c723e                                                    ; 7248: d0 f4       Pt
    jmp drawClearScreen                                               ; 724a: 4c 38 7e    ...

; $724d referenced 1 time by $70f7
gamePlaceShip
    ; On Entry:
    ;     bufferDraw is an input
    lda #$ff                                                          ; 724d: a9 ff       ).
    sta tempBlock                                                     ; 724f: 85 56       ..
    lda #0                                                            ; 7251: a9 00       ).
    sta tempBlock+1                                                   ; 7253: 85 57       ..
    lda #$15                                                          ; 7255: a9 15       ).
    sta playerShipX                                                   ; 7257: 85 7c       ..
    clc                                                               ; 7259: 18          .
    adc bufferDraw                                                    ; 725a: 65 87       ..
    tay                                                               ; 725c: a8          (
    ldx #4                                                            ; 725d: a2 04       ".
; $725f referenced 1 time by $7273
loop_c725f
    lda lb422,y                                                       ; 725f: b9 22 b4    9.4
    cmp tempBlock                                                     ; 7262: c5 56       E.
    bcs c7268                                                         ; 7264: b0 02       0.
    sta tempBlock                                                     ; 7266: 85 56       ..
; $7268 referenced 1 time by $7264
c7268
    lda lb322,y                                                       ; 7268: b9 22 b3    9.3
    cmp tempBlock+1                                                   ; 726b: c5 57       E.
    bcc c7271                                                         ; 726d: 90 02       ..
    sta tempBlock+1                                                   ; 726f: 85 57       ..
; $7271 referenced 1 time by $726d
c7271
    iny                                                               ; 7271: c8          H
    dex                                                               ; 7272: ca          J
    bne loop_c725f                                                    ; 7273: d0 ea       Pj
    lda tempBlock                                                     ; 7275: a5 56       %.
    sec                                                               ; 7277: 38          .
    sbc #$10                                                          ; 7278: e9 10       i.
    sta playerShipY                                                   ; 727a: 85 7d       ..
    sec                                                               ; 727c: 38          .
    sbc #$0c                                                          ; 727d: e9 0c       i.
    cmp tempBlock+1                                                   ; 727f: c5 57       E.
    bcs return_11                                                     ; 7281: b0 06       0.
    lda #$0c                                                          ; 7283: a9 0c       ).
    adc tempBlock+1                                                   ; 7285: 65 57       ..
    sta playerShipY                                                   ; 7287: 85 7d       ..
; $7289 referenced 1 time by $7281
return_11
    rts                                                               ; 7289: 60          .

; $728a referenced 1 time by $7126
gameCheckStage
    ; On Entry:
    ;     Bit7Mask, nextStage, stopScrolling, zWorldPtr and zWorldPtr+1 are inputs
    ; On Exit:
    ;     C: clear
    ldy #2                                                            ; 728a: a0 02        .
    lda (zWorldPtr),y                                                 ; 728c: b1 50       1.
    bit Bit7Mask                                                      ; 728e: 24 72       ..
    beq c729b                                                         ; 7290: f0 09       p.
    lda lb2ae                                                         ; 7292: ad ae b2    -.2
    bne c7299                                                         ; 7295: d0 02       P.
    lda #$40                                                          ; 7297: a9 40       ).
; $7299 referenced 1 time by $7295
c7299
    sta nextStage                                                     ; 7299: 85 85       ..
; $729b referenced 1 time by $7290
c729b
    lda nextStage                                                     ; 729b: a5 85       %.
    bmi return_12                                                     ; 729d: 30 25       ..
    lda stopScrolling                                                 ; 729f: a5 7f       %.
    bne return_12                                                     ; 72a1: d0 21       P.
    dec nextStage                                                     ; 72a3: c6 85       F.
    bne return_12                                                     ; 72a5: d0 1d       P.
    dec nextStage                                                     ; 72a7: c6 85       F.
    sty updateHUD                                                     ; 72a9: 84 8d       ..  ; Y=2
    lda lb2ae                                                         ; 72ab: ad ae b2    -.2
    beq c72c1                                                         ; 72ae: f0 11       p.
    dec lb2ad                                                         ; 72b0: ce ad b2    N-2
    bpl return_12                                                     ; 72b3: 10 0f       ..
    lda #0                                                            ; 72b5: a9 00       ).
    sta enemyHit                                                      ; 72b7: 85 90       ..
    jsr gameAddScore                                                  ; 72b9: 20 38 77    ...
    lda #1                                                            ; 72bc: a9 01       ).
    sta victory                                                       ; 72be: 85 84       ..
    rts                                                               ; 72c0: 60          .

; $72c1 referenced 1 time by $72ae
c72c1
    inc lb2ad                                                         ; 72c1: ee ad b2    n-2
; $72c4 referenced 4 times by $729d, $72a1, $72a5, $72b3
return_12
    rts                                                               ; 72c4: 60          .

; $72c5 referenced 1 time by $712f
gameAI
    ; On Entry:
    ;     C is an input
    ;     Bit12Mask, Bit1Mask, Bit34Mask, Bit3Mask, Bit5Mask, Bit8432Mask, Bit8Mask,
    ;     bufferDraw, bufferInsert, playerShipX, playerShipY and VARPNT are inputs
    lda VARPNT                                                        ; 72c5: a5 83       %.
    sta inFlight                                                      ; 72c7: 85 82       ..
    lda #0                                                            ; 72c9: a9 00       ).
    sta VARPNT                                                        ; 72cb: 85 83       ..
    ldy bufferInsert                                                  ; 72cd: a4 86       $.
    iny                                                               ; 72cf: c8          H
    iny                                                               ; 72d0: c8          H
    iny                                                               ; 72d1: c8          H
    iny                                                               ; 72d2: c8          H
    sty tempBlock+3                                                   ; 72d3: 84 59       ..
    ldy bufferDraw                                                    ; 72d5: a4 87       $.
; $72d7 referenced 1 time by $7371
c72d7
    lda lb522,y                                                       ; 72d7: b9 22 b5    9.5
    beq c735a                                                         ; 72da: f0 7e       p.
    bit Bit12Mask                                                     ; 72dc: 24 74       ..
    beq c72f0                                                         ; 72de: f0 10       p.
    adc #$10                                                          ; 72e0: 69 10       ..
    and #$70                                                          ; 72e2: 29 70       ..
    sta tempBlock+2                                                   ; 72e4: 85 58       ..
    lda lb522,y                                                       ; 72e6: b9 22 b5    9.5
    and #$8f                                                          ; 72e9: 29 8f       ..
    ora tempBlock+2                                                   ; 72eb: 05 58       ..
    sta lb522,y                                                       ; 72ed: 99 22 b5    ..5
; $72f0 referenced 1 time by $72de
c72f0
    bit Bit8432Mask                                                   ; 72f0: 24 77       ..
    bne c7334                                                         ; 72f2: d0 40       P.
    lda inFlight                                                      ; 72f4: a5 82       %.
    cmp #6                                                            ; 72f6: c9 06       I.
    bcs c731d                                                         ; 72f8: b0 23       0.
    lda lb622,y                                                       ; 72fa: b9 22 b6    9.6
    sec                                                               ; 72fd: 38          .
    sbc playerShipY                                                   ; 72fe: e5 7d       e.
    lsr                                                               ; 7300: 4a          .
    lsr                                                               ; 7301: 4a          .
    cmp #$1f                                                          ; 7302: c9 1f       I.
    bcs c731d                                                         ; 7304: b0 17       0.
    sta tempBlock+4                                                   ; 7306: 85 5a       ..
    lsr tempBlock+4                                                   ; 7308: 46 5a       ..
    lsr tempBlock+4                                                   ; 730a: 46 5a       ..
    clc                                                               ; 730c: 18          .
    adc tempBlock+4                                                   ; 730d: 65 5a       ..
    sta tempBlock+2                                                   ; 730f: 85 58       ..
    tya                                                               ; 7311: 98          .
    sec                                                               ; 7312: 38          .
    sbc bufferDraw                                                    ; 7313: e5 87       e.
    sbc playerShipX                                                   ; 7315: e5 7c       e.
    bcc c731d                                                         ; 7317: 90 04       ..
    cmp tempBlock+2                                                   ; 7319: c5 58       E.
    beq c7322                                                         ; 731b: f0 05       p.
; $731d referenced 3 times by $72f8, $7304, $7317
c731d
    lda lb522,y                                                       ; 731d: b9 22 b5    9.5
    bne c7334                                                         ; 7320: d0 12       P.
; $7322 referenced 1 time by $731b
c7322
    iny                                                               ; 7322: c8          H
    lda lb522,y                                                       ; 7323: b9 22 b5    9.5
    ora #$80                                                          ; 7326: 09 80       ..
    sta lb522,y                                                       ; 7328: 99 22 b5    ..5
    dey                                                               ; 732b: 88          .
    lda lb522,y                                                       ; 732c: b9 22 b5    9.5
    ora #$80                                                          ; 732f: 09 80       ..
    sta lb522,y                                                       ; 7331: 99 22 b5    ..5
; $7334 referenced 2 times by $72f2, $7320
c7334
    bit Bit8Mask                                                      ; 7334: 24 73       ..
    beq c735a                                                         ; 7336: f0 22       p.
    inc VARPNT                                                        ; 7338: e6 83       f.
    bit Bit1Mask                                                      ; 733a: 24 6c       ..
    bne c7348                                                         ; 733c: d0 0a       P.
    bit Bit34Mask                                                     ; 733e: 24 75       ..
    bne c735a                                                         ; 7340: d0 18       P.
    jsr gameMonsterAI                                                 ; 7342: 20 b0 73    .0.
    jmp c735a                                                         ; 7345: 4c 5a 73    ...

; $7348 referenced 1 time by $733c
c7348
    lda lb622,y                                                       ; 7348: b9 22 b6    9.6
    sec                                                               ; 734b: 38          .
    sbc #3                                                            ; 734c: e9 03       i.
    cmp #8                                                            ; 734e: c9 08       I.
    bcs c7357                                                         ; 7350: b0 05       0.
    lda #0                                                            ; 7352: a9 00       ).
    sta lb522,y                                                       ; 7354: 99 22 b5    ..5
; $7357 referenced 1 time by $7350
c7357
    sta lb622,y                                                       ; 7357: 99 22 b6    ..6
; $735a referenced 4 times by $72da, $7336, $7340, $7345
c735a
    lda lb822,y                                                       ; 735a: b9 22 b8    9.8
    beq c736b                                                         ; 735d: f0 0c       p.
    clc                                                               ; 735f: 18          .
    adc #1                                                            ; 7360: 69 01       ..
    bit Bit3Mask                                                      ; 7362: 24 6e       ..
    beq c7368                                                         ; 7364: f0 02       p.
    lda #0                                                            ; 7366: a9 00       ).
; $7368 referenced 1 time by $7364
c7368
    sta lb822,y                                                       ; 7368: 99 22 b8    ..8
; $736b referenced 1 time by $735d
c736b
    iny                                                               ; 736b: c8          H
    cpy tempBlock+3                                                   ; 736c: c4 59       D.
    clc                                                               ; 736e: 18          .
    beq c7374                                                         ; 736f: f0 03       p.
    jmp c72d7                                                         ; 7371: 4c d7 72    .W.

; $7374 referenced 1 time by $736f
c7374
    ldx #1                                                            ; 7374: a2 01       ".
; $7376 referenced 1 time by $73ac
c7376
    lda lb31e,x                                                       ; 7376: bd 1e b3    =.3
    beq c73ab                                                         ; 7379: f0 30       p.
    clc                                                               ; 737b: 18          .
    adc #3                                                            ; 737c: 69 03       ..
    sta lb31e,x                                                       ; 737e: 9d 1e b3    ..3
    lda lb320,x                                                       ; 7381: bd 20 b3    =.3
    beq c738e                                                         ; 7384: f0 08       p.
    dec lb320,x                                                       ; 7386: de 20 b3    ^.3
    inc lb31c,x                                                       ; 7389: fe 1c b3    ~.3
    bne c7395                                                         ; 738c: d0 07       P.
; $738e referenced 1 time by $7384
c738e
    lda stopScrolling                                                 ; 738e: a5 7f       %.
    bne c7395                                                         ; 7390: d0 03       P.
    dec lb31c,x                                                       ; 7392: de 1c b3    ^.3
; $7395 referenced 2 times by $738c, $7390
c7395
    lda lb31c,x                                                       ; 7395: bd 1c b3    =.3
    bmi c73a6                                                         ; 7398: 30 0c       ..
    adc bufferDraw                                                    ; 739a: 65 87       ..
    tay                                                               ; 739c: a8          (
    lda lb422,y                                                       ; 739d: b9 22 b4    9.4
    sec                                                               ; 73a0: 38          .
    sbc lb31e,x                                                       ; 73a1: fd 1e b3    }.3
    bcs c73ab                                                         ; 73a4: b0 05       0.
; $73a6 referenced 1 time by $7398
c73a6
    lda #0                                                            ; 73a6: a9 00       ).
    sta lb31e,x                                                       ; 73a8: 9d 1e b3    ..3
; $73ab referenced 2 times by $7379, $73a4
c73ab
    dex                                                               ; 73ab: ca          J
    bpl c7376                                                         ; 73ac: 10 c8       .H
    clc                                                               ; 73ae: 18          .
    rts                                                               ; 73af: 60          .

; $73b0 referenced 1 time by $7342
gameMonsterAI
    ; On Entry:
    ;     A, Y and C are inputs
    ;     Bit5Mask and playerShipY are inputs
    and #$60                                                          ; 73b0: 29 60       ..
    beq c73bf                                                         ; 73b2: f0 0b       p.
    lda #$20                                                          ; 73b4: a9 20       ).
    adc lb522,y                                                       ; 73b6: 79 22 b5    ..5
    ora #$80                                                          ; 73b9: 09 80       ..
    sta lb522,y                                                       ; 73bb: 99 22 b5    ..5
    rts                                                               ; 73be: 60          .

; $73bf referenced 1 time by $73b2
c73bf
    sty tempBlock+2                                                   ; 73bf: 84 58       ..
    ldx #3                                                            ; 73c1: a2 03       ".
    lda lb522,y                                                       ; 73c3: b9 22 b5    9.5
    bit Bit5Mask                                                      ; 73c6: 24 70       ..
    bne c7412                                                         ; 73c8: d0 48       P.
    lda lb622,y                                                       ; 73ca: b9 22 b6    9.6
    sec                                                               ; 73cd: 38          .
    sbc #4                                                            ; 73ce: e9 04       i.
    sbc #$0d                                                          ; 73d0: e9 0d       i.
    dey                                                               ; 73d2: 88          .
; $73d3 referenced 1 time by $73dc
loop_c73d3
    cmp lb322,y                                                       ; 73d3: d9 22 b3    Y.3
    beq c73fe                                                         ; 73d6: f0 26       p.
    bcc c73fe                                                         ; 73d8: 90 24       ..
    iny                                                               ; 73da: c8          H
    dex                                                               ; 73db: ca          J
    bne loop_c73d3                                                    ; 73dc: d0 f5       Pu
    ldx #3                                                            ; 73de: a2 03       ".
    ldy tempBlock+2                                                   ; 73e0: a4 58       $.
; $73e2 referenced 1 time by $73ed
loop_c73e2
    lda lb622,y                                                       ; 73e2: b9 22 b6    9.6
    sec                                                               ; 73e5: 38          .
    sbc #4                                                            ; 73e6: e9 04       i.
    sta lb622,y                                                       ; 73e8: 99 22 b6    ..6
    iny                                                               ; 73eb: c8          H
    dex                                                               ; 73ec: ca          J
    bne loop_c73e2                                                    ; 73ed: d0 f3       Ps
; $73ef referenced 1 time by $7435
c73ef
    clc                                                               ; 73ef: 18          .
    ldy tempBlock+2                                                   ; 73f0: a4 58       $.
    ldx #4                                                            ; 73f2: a2 04       ".
; $73f4 referenced 1 time by $73fb
loop_c73f4
    cmp playerShipY                                                   ; 73f4: c5 7d       E.
    beq c7409                                                         ; 73f6: f0 11       p.
    adc #1                                                            ; 73f8: 69 01       ..
    dex                                                               ; 73fa: ca          J
    bne loop_c73f4                                                    ; 73fb: d0 f7       Pw
    rts                                                               ; 73fd: 60          .

; $73fe referenced 3 times by $73d6, $73d8, $741e
c73fe
    ldy tempBlock+2                                                   ; 73fe: a4 58       $.
    lda lb522,y                                                       ; 7400: b9 22 b5    9.5
    eor #$30                                                          ; 7403: 49 30       ..
    sta lb522,y                                                       ; 7405: 99 22 b5    ..5
    rts                                                               ; 7408: 60          .

; $7409 referenced 1 time by $73f6
c7409
    lda lb522,y                                                       ; 7409: b9 22 b5    9.5
    ora #$20                                                          ; 740c: 09 20       ..
    sta lb522,y                                                       ; 740e: 99 22 b5    ..5
    rts                                                               ; 7411: 60          .

; $7412 referenced 1 time by $73c8
c7412
    lda lb622,y                                                       ; 7412: b9 22 b6    9.6
    clc                                                               ; 7415: 18          .
    adc #4                                                            ; 7416: 69 04       ..
    ldx #3                                                            ; 7418: a2 03       ".
    dey                                                               ; 741a: 88          .
; $741b referenced 1 time by $7422
loop_c741b
    cmp lb422,y                                                       ; 741b: d9 22 b4    Y.4
    bcs c73fe                                                         ; 741e: b0 de       0^
    iny                                                               ; 7420: c8          H
    dex                                                               ; 7421: ca          J
    bne loop_c741b                                                    ; 7422: d0 f7       Pw
    ldx #3                                                            ; 7424: a2 03       ".
    ldy tempBlock+2                                                   ; 7426: a4 58       $.
; $7428 referenced 1 time by $7433
loop_c7428
    lda lb622,y                                                       ; 7428: b9 22 b6    9.6
    clc                                                               ; 742b: 18          .
    adc #4                                                            ; 742c: 69 04       ..
    sta lb622,y                                                       ; 742e: 99 22 b6    ..6
    iny                                                               ; 7431: c8          H
    dex                                                               ; 7432: ca          J
    bne loop_c7428                                                    ; 7433: d0 f3       Ps
    beq c73ef                                                         ; 7435: f0 b8       p8  ; ALWAYS branch

    rts                                                               ; 7437: 60          .

; $7438 referenced 6 times by $6e9c, $70c2, $70e3, $70e6, $7121, $71fa
gameWorldMove
    ; On Entry:
    ;     Bit1Mask, Bit2Mask, bufferInsert, dangerTickCount, dangerTickIdx, gameMode,
    ;     monsterCnt, terrainOrigin, zWorldPtr and zWorldPtr+1 are inputs
    ; On Exit:
    ;     C: clear
    jsr gameUpdateDangerBar                                           ; 7438: 20 0d 75    ...
    clc                                                               ; 743b: 18          .
    inc bufferInsert                                                  ; 743c: e6 86       f.
    ldx bufferInsert                                                  ; 743e: a6 86       &.
    inx                                                               ; 7440: e8          h
    inx                                                               ; 7441: e8          h
    inx                                                               ; 7442: e8          h
    lda #0                                                            ; 7443: a9 00       ).
    sta lb522,x                                                       ; 7445: 9d 22 b5    ..5
    sta lb622,x                                                       ; 7448: 9d 22 b6    ..6
    ldx bufferInsert                                                  ; 744b: a6 86       &.
    lda lb2ae                                                         ; 744d: ad ae b2    -.2
    bne c7477                                                         ; 7450: d0 25       P.
    clc                                                               ; 7452: 18          .   ; Redundant instruction?
    lda zWorldPtr                                                     ; 7453: a5 50       %.
    adc #3                                                            ; 7455: 69 03       ..
    sta zWorldPtr                                                     ; 7457: 85 50       ..
    bcc c745e                                                         ; 7459: 90 03       ..
    inc zWorldPtr+1                                                   ; 745b: e6 51       f.
    clc                                                               ; 745d: 18          .
; $745e referenced 1 time by $7459
c745e
    ldy #0                                                            ; 745e: a0 00        .
    lda (zWorldPtr),y                                                 ; 7460: b1 50       1.
    sta lb422,x                                                       ; 7462: 9d 22 b4    ..4
    iny                                                               ; 7465: c8          H   ; Y=1
    lda (zWorldPtr),y                                                 ; 7466: b1 50       1.
    sta lb322,x                                                       ; 7468: 9d 22 b3    ..3
    lda terrainOrigin                                                 ; 746b: a5 7e       %.
    bne return_13                                                     ; 746d: d0 3b       P.
    iny                                                               ; 746f: c8          H   ; Y=2
    lda (zWorldPtr),y                                                 ; 7470: b1 50       1.
    beq return_13                                                     ; 7472: f0 36       p.
    jmp gameWorldFlag                                                 ; 7474: 4c 36 75    ...

; $7477 referenced 1 time by $7450
c7477
    ; Subtract 3 from zWorldPtr (16 bits)
    sec                                                               ; 7477: 38          .
    lda zWorldPtr                                                     ; 7478: a5 50       %.
    sbc #3                                                            ; 747a: e9 03       i.
    sta zWorldPtr                                                     ; 747c: 85 50       ..
    bcs c7482                                                         ; 747e: b0 02       0.
    dec zWorldPtr+1                                                   ; 7480: c6 51       F.
; $7482 referenced 1 time by $747e
c7482
    clc                                                               ; 7482: 18          .
    ldy #6                                                            ; 7483: a0 06        .
    lda (zWorldPtr),y                                                 ; 7485: b1 50       1.
    sta lb422,x                                                       ; 7487: 9d 22 b4    ..4
    iny                                                               ; 748a: c8          H   ; Y=7
    lda (zWorldPtr),y                                                 ; 748b: b1 50       1.
    sta lb322,x                                                       ; 748d: 9d 22 b3    ..3
    lda terrainOrigin                                                 ; 7490: a5 7e       %.
    bne return_13                                                     ; 7492: d0 16       P.
    ldy #8                                                            ; 7494: a0 08        .
    lda (zWorldPtr),y                                                 ; 7496: b1 50       1.
    bit Bit1Mask                                                      ; 7498: 24 6c       ..
    beq c749f                                                         ; 749a: f0 03       p.
    jmp gameWorldFlag                                                 ; 749c: 4c 36 75    ...

; $749f referenced 1 time by $749a
c749f
    ldy #2                                                            ; 749f: a0 02        .
    lda (zWorldPtr),y                                                 ; 74a1: b1 50       1.
    bit Bit2Mask                                                      ; 74a3: 24 6d       ..
    beq return_13                                                     ; 74a5: f0 03       p.
    jmp gameWorldFlag                                                 ; 74a7: 4c 36 75    ...

; $74aa referenced 4 times by $746d, $7472, $7492, $74a5
return_13
    rts                                                               ; 74aa: 60          .

; $74ab referenced 2 times by $70bb, $71f7
gameFindStage
    ; On Entry:
    ;     Bit7Mask, dangerTickCount and dangerTickIdx are inputs
    ldy #2                                                            ; 74ab: a0 02        .
    lda lb2ae                                                         ; 74ad: ad ae b2    -.2
    bne c74dd                                                         ; 74b0: d0 2b       P.
    lda #$23                                                          ; 74b2: a9 23       ).
    sta zWorldPtr                                                     ; 74b4: 85 50       ..
    lda #$8c                                                          ; 74b6: a9 8c       ).
    sta zWorldPtr+1                                                   ; 74b8: 85 51       ..
    lda lb2ad                                                         ; 74ba: ad ad b2    --2
    beq c750b                                                         ; 74bd: f0 4c       p.
    sta tempBlock+1                                                   ; 74bf: 85 57       ..
; $74c1 referenced 1 time by $74db
loop_c74c1
    lda (zWorldPtr),y                                                 ; 74c1: b1 50       1.  ; Offset Y=2
    bit Bit7Mask                                                      ; 74c3: 24 72       ..
    beq c74c9                                                         ; 74c5: f0 02       p.
    dec tempBlock+1                                                   ; 74c7: c6 57       F.
; $74c9 referenced 1 time by $74c5
c74c9
    ; Add 3 to zWorldPtr (16 bits)
    lda zWorldPtr                                                     ; 74c9: a5 50       %.
    clc                                                               ; 74cb: 18          .
    adc #3                                                            ; 74cc: 69 03       ..
    sta zWorldPtr                                                     ; 74ce: 85 50       ..
    bcc c74d4                                                         ; 74d0: 90 02       ..
    inc zWorldPtr+1                                                   ; 74d2: e6 51       f.
; $74d4 referenced 1 time by $74d0
c74d4
    jsr gameUpdateDangerBar                                           ; 74d4: 20 0d 75    ...
    lda tempBlock+1                                                   ; 74d7: a5 57       %.
    beq c750b                                                         ; 74d9: f0 30       p.
    bne loop_c74c1                                                    ; 74db: d0 e4       Pd  ; ALWAYS branch

; $74dd referenced 1 time by $74b0
c74dd
    lda #$7a                                                          ; 74dd: a9 7a       ).
    sta zWorldPtr                                                     ; 74df: 85 50       ..
    lda #$a7 ; '''                                                    ; 74e1: a9 a7       )'
    sta zWorldPtr+1                                                   ; 74e3: 85 51       ..
    lda #4                                                            ; 74e5: a9 04       ).
    sec                                                               ; 74e7: 38          .
    sbc lb2ad                                                         ; 74e8: ed ad b2    m-2
    beq c750b                                                         ; 74eb: f0 1e       p.
    sta tempBlock+1                                                   ; 74ed: 85 57       ..
; $74ef referenced 1 time by $7509
loop_c74ef
    lda (zWorldPtr),y                                                 ; 74ef: b1 50       1.  ; Offset Y=2
    bit Bit7Mask                                                      ; 74f1: 24 72       ..
    beq c74f7                                                         ; 74f3: f0 02       p.
    dec tempBlock+1                                                   ; 74f5: c6 57       F.
; $74f7 referenced 1 time by $74f3
c74f7
    ; Subtract 3 from zWorldPtr (16 bits)
    lda zWorldPtr                                                     ; 74f7: a5 50       %.
    sec                                                               ; 74f9: 38          .
    sbc #3                                                            ; 74fa: e9 03       i.
    sta zWorldPtr                                                     ; 74fc: 85 50       ..
    bcs c7502                                                         ; 74fe: b0 02       0.
    dec zWorldPtr+1                                                   ; 7500: c6 51       F.
; $7502 referenced 1 time by $74fe
c7502
    jsr gameUpdateDangerBar                                           ; 7502: 20 0d 75    ...
    lda tempBlock+1                                                   ; 7505: a5 57       %.
    beq c750b                                                         ; 7507: f0 02       p.
    bne loop_c74ef                                                    ; 7509: d0 e4       Pd  ; ALWAYS branch

; $750b referenced 4 times by $74bd, $74d9, $74eb, $7507
c750b
    clc                                                               ; 750b: 18          .
    rts                                                               ; 750c: 60          .

; $750d referenced 3 times by $7438, $74d4, $7502
gameUpdateDangerBar
    ; On Entry:
    ;     dangerTickCount and dangerTickIdx are inputs
    ; On Exit:
    ;     Y is preserved
    dec dangerTickCount                                               ; 750d: c6 89       F.
    beq c7512                                                         ; 750f: f0 01       p.
    rts                                                               ; 7511: 60          .

; $7512 referenced 1 time by $750f
c7512
    lda #$c2 ; 'B'                                                    ; 7512: a9 c2       )B
    sta dangerTickCount                                               ; 7514: 85 89       ..
    ldx dangerTickIdx                                                 ; 7516: a6 8a       &.
    lda lb308,x                                                       ; 7518: bd 08 b3    =.3
    cmp #$20                                                          ; 751b: c9 20       I.
    beq c752b                                                         ; 751d: f0 0c       p.
    cmp #$84                                                          ; 751f: c9 84       I.
    beq c7528                                                         ; 7521: f0 05       p.
    inc lb308,x                                                       ; 7523: fe 08 b3    ~.3
    bne c7530                                                         ; 7526: d0 08       P.
; $7528 referenced 1 time by $7521
c7528
    inx                                                               ; 7528: e8          h
    stx dangerTickIdx                                                 ; 7529: 86 8a       ..
; $752b referenced 1 time by $751d
c752b
    lda #$80                                                          ; 752b: a9 80       ).
    sta lb308,x                                                       ; 752d: 9d 08 b3    ..3
; $7530 referenced 1 time by $7526
c7530
    lda #2                                                            ; 7530: a9 02       ).
    sta updateHUD                                                     ; 7532: 85 8d       ..
    clc                                                               ; 7534: 18          .
    rts                                                               ; 7535: 60          .

; $7536 referenced 7 times by $6f1e, $6f2b, $7096, $70b7, $7474, $749c, $74a7
gameWorldFlag
    ; On Entry:
    ;     C: clear
    ;     A and X are inputs
    ;     Bit1Mask, Bit2Mask, gameMode and monsterCnt are inputs
    bit Bit2Mask                                                      ; 7536: 24 6d       ..
    beq c7590                                                         ; 7538: f0 56       p.
    lda gameMode                                                      ; 753a: a5 7b       %.
    bit Bit2Mask                                                      ; 753c: 24 6d       ..
    bne c7548                                                         ; 753e: d0 08       P.
    lda lb2ad                                                         ; 7540: ad ad b2    --2
    cmp #4                                                            ; 7543: c9 04       I.
    clc                                                               ; 7545: 18          .
    beq c7576                                                         ; 7546: f0 2e       p.
; $7548 referenced 1 time by $753e
c7548
    lda lb422,x                                                       ; 7548: bd 22 b4    =.4
    sbc #0                                                            ; 754b: e9 00       i.  ; Carry is clear, so subtracting 1
    tay                                                               ; 754d: a8          (
    sta lb622,x                                                       ; 754e: 9d 22 b6    ..6
    lda #2                                                            ; 7551: a9 02       ).
    sta lb522,x                                                       ; 7553: 9d 22 b5    ..5
    inx                                                               ; 7556: e8          h
    tya                                                               ; 7557: 98          .
    sta lb622,x                                                       ; 7558: 9d 22 b6    ..6
    lda #6                                                            ; 755b: a9 06       ).
    sta lb522,x                                                       ; 755d: 9d 22 b5    ..5
    inx                                                               ; 7560: e8          h
    tya                                                               ; 7561: 98          .
    sta lb622,x                                                       ; 7562: 9d 22 b6    ..6
    lda #$0a                                                          ; 7565: a9 0a       ).
    sta lb522,x                                                       ; 7567: 9d 22 b5    ..5
    inx                                                               ; 756a: e8          h
    tya                                                               ; 756b: 98          .
    sta lb622,x                                                       ; 756c: 9d 22 b6    ..6
    lda #$0e                                                          ; 756f: a9 0e       ).
    sta lb522,x                                                       ; 7571: 9d 22 b5    ..5
    clc                                                               ; 7574: 18          .
    rts                                                               ; 7575: 60          .

; $7576 referenced 1 time by $7546
c7576
    lda lb422,x                                                       ; 7576: bd 22 b4    =.4
    sbc #0                                                            ; 7579: e9 00       i.  ; Carry is clear, so subtracting 1
    tay                                                               ; 757b: a8          (
    sta lb622,x                                                       ; 757c: 9d 22 b6    ..6
    lda #3                                                            ; 757f: a9 03       ).
    sta lb522,x                                                       ; 7581: 9d 22 b5    ..5
    inx                                                               ; 7584: e8          h
    tya                                                               ; 7585: 98          .
    sta lb622,x                                                       ; 7586: 9d 22 b6    ..6
    lda #7                                                            ; 7589: a9 07       ).
    sta lb522,x                                                       ; 758b: 9d 22 b5    ..5
    clc                                                               ; 758e: 18          .
    rts                                                               ; 758f: 60          .

; $7590 referenced 1 time by $7538
c7590
    bit Bit1Mask                                                      ; 7590: 24 6c       ..
    beq return_14                                                     ; 7592: f0 4e       p.
    ldy lb2ad                                                         ; 7594: ac ad b2    ,-2
    lda lb2af,y                                                       ; 7597: b9 af b2    9/2
    beq c75a0                                                         ; 759a: f0 04       p.
    dec monsterCnt                                                    ; 759c: c6 81       F.
    beq c75ba                                                         ; 759e: f0 1a       p.
; $75a0 referenced 1 time by $759a
c75a0
    lda lb422,x                                                       ; 75a0: bd 22 b4    =.4
    sbc #0                                                            ; 75a3: e9 00       i.  ; Carry is clear, so subtracting 1
    tay                                                               ; 75a5: a8          (
    sta lb622,x                                                       ; 75a6: 9d 22 b6    ..6
    lda #1                                                            ; 75a9: a9 01       ).
    sta lb522,x                                                       ; 75ab: 9d 22 b5    ..5
    inx                                                               ; 75ae: e8          h
    tya                                                               ; 75af: 98          .
    sta lb622,x                                                       ; 75b0: 9d 22 b6    ..6
    lda #5                                                            ; 75b3: a9 05       ).
    sta lb522,x                                                       ; 75b5: 9d 22 b5    ..5
    clc                                                               ; 75b8: 18          .
    rts                                                               ; 75b9: 60          .

; $75ba referenced 1 time by $759e
c75ba
    lda #4                                                            ; 75ba: a9 04       ).
    sta monsterCnt                                                    ; 75bc: 85 81       ..
    lda lb422,x                                                       ; 75be: bd 22 b4    =.4
    sbc #0                                                            ; 75c1: e9 00       i.  ; Carry is clear, so subtracting 1
    tay                                                               ; 75c3: a8          (
    sta lb622,x                                                       ; 75c4: 9d 22 b6    ..6
    lda #$80                                                          ; 75c7: a9 80       ).
    sta lb522,x                                                       ; 75c9: 9d 22 b5    ..5
    inx                                                               ; 75cc: e8          h
    tya                                                               ; 75cd: 98          .
    sta lb622,x                                                       ; 75ce: 9d 22 b6    ..6
    lda #$84                                                          ; 75d1: a9 84       ).
    sta lb522,x                                                       ; 75d3: 9d 22 b5    ..5
    inx                                                               ; 75d6: e8          h
    tya                                                               ; 75d7: 98          .
    sta lb622,x                                                       ; 75d8: 9d 22 b6    ..6
    lda #$88                                                          ; 75db: a9 88       ).
    sta lb522,x                                                       ; 75dd: 9d 22 b5    ..5
    clc                                                               ; 75e0: 18          .
    rts                                                               ; 75e1: 60          .

; $75e2 referenced 1 time by $7592
return_14
    rts                                                               ; 75e2: 60          .

; $75e3 referenced 2 times by $8033, $803c
gamePlayerCollision
    lda #0                                                            ; 75e3: a9 00       ).
    sta zCollision                                                    ; 75e5: 85 55       ..
    lda playerDead                                                    ; 75e7: a5 80       %.
    beq c75ec                                                         ; 75e9: f0 01       p.
    rts                                                               ; 75eb: 60          .

; $75ec referenced 1 time by $75e9
c75ec
    lda #$20                                                          ; 75ec: a9 20       ).
    sta playerDead                                                    ; 75ee: 85 80       ..
    lda #2                                                            ; 75f0: a9 02       ).
    sta updateHUD                                                     ; 75f2: 85 8d       ..
    lda #1                                                            ; 75f4: a9 01       ).
    sta stopScrolling                                                 ; 75f6: 85 7f       ..
    lda gameMode                                                      ; 75f8: a5 7b       %.
    bne return_15                                                     ; 75fa: d0 0c       P.
    ; Decrement lb2a9 (2 digits, BCD)
    sed                                                               ; 75fc: f8          x
    lda lb2a9                                                         ; 75fd: ad a9 b2    -)2
    sec                                                               ; 7600: 38          .
    sbc #1                                                            ; 7601: e9 01       i.
    sta lb2a9                                                         ; 7603: 8d a9 b2    .)2
    cld                                                               ; 7606: d8          X
    clc                                                               ; 7607: 18          .
; $7608 referenced 1 time by $75fa
return_15
    rts                                                               ; 7608: 60          .

; $7609 referenced 1 time by $7161
gameNextPlayer
    ; On Entry:
    ;     zVramH: $20 or $40
    ;     activePlayer, numPlayers, tempBlock+12 and tempBlock+14 are inputs
    lda lb2a9                                                         ; 7609: ad a9 b2    -)2
    bne c7633                                                         ; 760c: d0 25       P.
    lda #$f5 ; 'u'                                                    ; 760e: a9 f5       )u
    sta tempBlock+1                                                   ; 7610: 85 57       ..
    lda #$87                                                          ; 7612: a9 87       ).
    sta tempBlock+2                                                   ; 7614: 85 58       ..
    lda #0                                                            ; 7616: a9 00       ).
    sta tempBlock+10                                                  ; 7618: 85 60       ..
    lda #$28                                                          ; 761a: a9 28       ).
    sta tempBlock+11                                                  ; 761c: 85 61       ..
    jsr textOut                                                       ; 761e: 20 3f 84    ...
    jsr drawPresent                                                   ; 7621: 20 e7 79    .g.
    lda #0                                                            ; 7624: a9 00       ).
    bit KBDSTRB                                                       ; 7626: 2c 10 c0    ..@ ; Clear the keyboard strobe
    sta lastInput                                                     ; 7629: 85 92       ..
; $762b referenced 1 time by $762e
loop_c762b
    jsr inputCheckForInput                                            ; 762b: 20 68 62    ...
    beq loop_c762b                                                    ; 762e: f0 fb       p{
    jsr uiCheckHighScore                                              ; 7630: 20 c1 6a    .A.
; $7633 referenced 1 time by $760c
c7633
    lda numPlayers                                                    ; 7633: a5 79       %.
    beq return_16                                                     ; 7635: f0 1e       p.
    ldy activePlayer                                                  ; 7637: a4 7a       $.
    jsr gameStatsToPlayer                                             ; 7639: 20 56 76    ...
    ldy #0                                                            ; 763c: a0 00        .
    lda activePlayer                                                  ; 763e: a5 7a       %.
    eor #1                                                            ; 7640: 49 01       ..
    tax                                                               ; 7642: aa          *
    beq c7647                                                         ; 7643: f0 02       p.
    ldy #$0b                                                          ; 7645: a0 0b        .
; $7647 referenced 1 time by $7643
c7647
    lda lb2b4,y                                                       ; 7647: b9 b4 b2    942
    beq return_16                                                     ; 764a: f0 09       p.
    ldy activePlayer                                                  ; 764c: a4 7a       $.  ; Redundant instruction?
    stx activePlayer                                                  ; 764e: 86 7a       ..
    ldy activePlayer                                                  ; 7650: a4 7a       $.
    jsr gamePlayerToStats                                             ; 7652: 20 6a 76    ...
; $7655 referenced 2 times by $7635, $764a
return_16
    rts                                                               ; 7655: 60          .

; $7656 referenced 4 times by $7198, $719d, $7639, $76b9
gameStatsToPlayer
    ; On Entry:
    ;     Y is an input
    ldx #$0a                                                          ; 7656: a2 0a       ".
    dey                                                               ; 7658: 88          .
    bne c765d                                                         ; 7659: d0 02       P.
    ldx #$15                                                          ; 765b: a2 15       ".
; $765d referenced 1 time by $7659
c765d
    ; Copy 11 bytes of memory from lb2a9 to lb2aa+X
    ldy #$0a                                                          ; 765d: a0 0a        .
; $765f referenced 1 time by $7667
loop_c765f
    lda lb2a9,y                                                       ; 765f: b9 a9 b2    9)2
    sta lb2b4,x                                                       ; 7662: 9d b4 b2    .42
    dex                                                               ; 7665: ca          J
    dey                                                               ; 7666: 88          .
    bpl loop_c765f                                                    ; 7667: 10 f6       .v
    rts                                                               ; 7669: 60          .

; $766a referenced 1 time by $7652
gamePlayerToStats
    ; On Entry:
    ;     Y is an input
    ldx #$0a                                                          ; 766a: a2 0a       ".
    dey                                                               ; 766c: 88          .
    bne c7671                                                         ; 766d: d0 02       P.
    ldx #$15                                                          ; 766f: a2 15       ".
; $7671 referenced 1 time by $766d
c7671
    ; Copy 11 bytes of memory from lb2aa+X to lb2a9
    ldy #$0a                                                          ; 7671: a0 0a        .
; $7673 referenced 1 time by $767b
loop_c7673
    lda lb2b4,x                                                       ; 7673: bd b4 b2    =42
    sta lb2a9,y                                                       ; 7676: 99 a9 b2    .)2
    dex                                                               ; 7679: ca          J
    dey                                                               ; 767a: 88          .
    bpl loop_c7673                                                    ; 767b: 10 f6       .v
    rts                                                               ; 767d: 60          .

; $767e referenced 1 time by $7167
gameWinSequence
    inc lb2a9                                                         ; 767e: ee a9 b2    n)2
    lda #1                                                            ; 7681: a9 01       ).
    sta updateHUD                                                     ; 7683: 85 8d       ..
    jsr uiUpdateGameHud                                               ; 7685: 20 b6 69    .6.
    jsr drawPresent                                                   ; 7688: 20 e7 79    .g.
    lda #7                                                            ; 768b: a9 07       ).
    sta tempBlock                                                     ; 768d: 85 56       ..
; $768f referenced 1 time by $7694
loop_c768f
    jsr drawInvertVisibleScreen                                       ; 768f: 20 02 7f    ...
    dec tempBlock                                                     ; 7692: c6 56       F.
    bne loop_c768f                                                    ; 7694: d0 f9       Py
    lda lb2ae                                                         ; 7696: ad ae b2    -.2
    eor #1                                                            ; 7699: 49 01       ..
    sta lb2ae                                                         ; 769b: 8d ae b2    ..2
    beq c76a2                                                         ; 769e: f0 02       p.
    lda #3                                                            ; 76a0: a9 03       ).
; $76a2 referenced 1 time by $769e
c76a2
    sta lb2ad                                                         ; 76a2: 8d ad b2    .-2
    jsr uiWinScreen                                                   ; 76a5: 20 87 68    ...
    ldx #3                                                            ; 76a8: a2 03       ".
; $76aa referenced 1 time by $76b0
loop_c76aa
    dex                                                               ; 76aa: ca          J
    bmi c76b7                                                         ; 76ab: 30 0a       ..
    lda lb2af,x                                                       ; 76ad: bd af b2    =/2
    bne loop_c76aa                                                    ; 76b0: d0 f8       Px
    lda #1                                                            ; 76b2: a9 01       ).
    sta lb2af,x                                                       ; 76b4: 9d af b2    ./2
; $76b7 referenced 1 time by $76ab
c76b7
    ldy activePlayer                                                  ; 76b7: a4 7a       $.
    jmp gameStatsToPlayer                                             ; 76b9: 4c 56 76    ...

; $76bc referenced 5 times by $7075, $8030, $826d, $8344, $8417
gameKillEnemy
    ; On Entry:
    ;     audioFrame, tempBlock+3 and zEnemyCol are inputs
    ; On Exit:
    ;     C: clear
    lda zEnemyCol                                                     ; 76bc: a5 54       %.
    sta tempBlock+4                                                   ; 76be: 85 5a       ..
    lda #0                                                            ; 76c0: a9 00       ).
    sta zCollision                                                    ; 76c2: 85 55       ..
    ldy #$ff                                                          ; 76c4: a0 ff        .
    sty enemyHitType                                                  ; 76c6: 84 91       ..
; $76c8 referenced 1 time by $7734
c76c8
    ldx tempBlock+4                                                   ; 76c8: a6 5a       &.
    lda lb522,x                                                       ; 76ca: bd 22 b5    =.5
    beq c7730                                                         ; 76cd: f0 61       p.
    sta enemyHit                                                      ; 76cf: 85 90       ..
    lsr                                                               ; 76d1: 4a          .
    bcc c76e3                                                         ; 76d2: 90 0f       ..
    lsr                                                               ; 76d4: 4a          .
    bcc c76df                                                         ; 76d5: 90 08       ..
    ldy #1                                                            ; 76d7: a0 01        .
    sty victory                                                       ; 76d9: 84 84       ..
    ldy #0                                                            ; 76db: a0 00        .
    beq c76ec                                                         ; 76dd: f0 0d       p.  ; ALWAYS branch

; $76df referenced 1 time by $76d5
c76df
    ldy #1                                                            ; 76df: a0 01        .
    bne c76ec                                                         ; 76e1: d0 09       P.  ; ALWAYS branch

; $76e3 referenced 1 time by $76d2
c76e3
    lsr                                                               ; 76e3: 4a          .
    bcc c76ea                                                         ; 76e4: 90 04       ..
    ldy #3                                                            ; 76e6: a0 03        .
    bne c76ec                                                         ; 76e8: d0 02       P.  ; ALWAYS branch

; $76ea referenced 1 time by $76e4
c76ea
    ldy #2                                                            ; 76ea: a0 02        .
; $76ec referenced 3 times by $76dd, $76e1, $76e8
c76ec
    sty enemyHitType                                                  ; 76ec: 84 91       ..
    bne c76f1                                                         ; 76ee: d0 01       P.
    iny                                                               ; 76f0: c8          H
; $76f1 referenced 1 time by $76ee
c76f1
    and #3                                                            ; 76f1: 29 03       ..
    sta tempBlock+2                                                   ; 76f3: 85 58       ..
    lda audioFrame                                                    ; 76f5: a5 97       %.
    ora #$10                                                          ; 76f7: 09 10       ..
    sta audioFrame                                                    ; 76f9: 85 97       ..
    lda #0                                                            ; 76fb: a9 00       ).
    sta audioExplFrame                                                ; 76fd: 85 98       ..
    lda tempBlock+4                                                   ; 76ff: a5 5a       %.
    sec                                                               ; 7701: 38          .
    sbc tempBlock+2                                                   ; 7702: e5 58       e.
    tax                                                               ; 7704: aa          *
    lda lb622,x                                                       ; 7705: bd 22 b6    =.6
    and #$f8 ; 'x'                                                    ; 7708: 29 f8       .x
    sta lb822,x                                                       ; 770a: 9d 22 b8    ..8
    lda #0                                                            ; 770d: a9 00       ).
    sta lb522,x                                                       ; 770f: 9d 22 b5    ..5
    sta lb622,x                                                       ; 7712: 9d 22 b6    ..6
    inx                                                               ; 7715: e8          h
    sta lb522,x                                                       ; 7716: 9d 22 b5    ..5
    sta lb622,x                                                       ; 7719: 9d 22 b6    ..6 ; A=0
    dey                                                               ; 771c: 88          .
    beq c7730                                                         ; 771d: f0 11       p.
    inx                                                               ; 771f: e8          h
    sta lb522,x                                                       ; 7720: 9d 22 b5    ..5
    sta lb622,x                                                       ; 7723: 9d 22 b6    ..6
    dey                                                               ; 7726: 88          .
    beq c7730                                                         ; 7727: f0 07       p.
    inx                                                               ; 7729: e8          h
    sta lb522,x                                                       ; 772a: 9d 22 b5    ..5
    sta lb622,x                                                       ; 772d: 9d 22 b6    ..6
; $7730 referenced 3 times by $76cd, $771d, $7727
c7730
    inc tempBlock+4                                                   ; 7730: e6 5a       f.
    dec tempBlock+3                                                   ; 7732: c6 59       F.
    bne c76c8                                                         ; 7734: d0 92       P.
    clc                                                               ; 7736: 18          .
    rts                                                               ; 7737: 60          .

; $7738 referenced 3 times by $72b9, $8274, $834b
gameAddScore
    ; On Entry:
    ;     A: 0, 1, 2 or 3
    ;     enemyHit is an input
    ; On Exit:
    ;     C: clear
    asl                                                               ; 7738: 0a          .   ; Shift clear bit out (clears carry)
    tax                                                               ; 7739: aa          *
    lda enemyHit                                                      ; 773a: a5 90       %.
    and #$80                                                          ; 773c: 29 80       ..
    bne c7744                                                         ; 773e: d0 04       P.
    lda #0                                                            ; 7740: a9 00       ).
    beq c7746                                                         ; 7742: f0 02       p.  ; ALWAYS branch

; $7744 referenced 1 time by $773e
c7744
    lda #4                                                            ; 7744: a9 04       ).
; $7746 referenced 1 time by $7742
c7746
    sed                                                               ; 7746: f8          x
    adc lad97,x                                                       ; 7747: 7d 97 ad    ..-
    adc lb2aa                                                         ; 774a: 6d aa b2    .*2
    sta lb2aa                                                         ; 774d: 8d aa b2    .*2
    inx                                                               ; 7750: e8          h
    lda lad97,x                                                       ; 7751: bd 97 ad    =.-
    adc lb2ab                                                         ; 7754: 6d ab b2    .+2
    sta lb2ab                                                         ; 7757: 8d ab b2    .+2
    bcc c7765                                                         ; 775a: 90 09       ..
    ; Increment lb2ac (2 digits, BCD)
    lda #0                                                            ; 775c: a9 00       ).
    adc lb2ac                                                         ; 775e: 6d ac b2    .,2 ; +1 because carry is set
    sta lb2ac                                                         ; 7761: 8d ac b2    .,2
    clc                                                               ; 7764: 18          .
; $7765 referenced 1 time by $775a
c7765
    cld                                                               ; 7765: d8          X
    lda #2                                                            ; 7766: a9 02       ).
    sta updateHUD                                                     ; 7768: 85 8d       ..
    rts                                                               ; 776a: 60          .

; $776b referenced 3 times by $6e0b, $70e9, $7136
terrainShow
    ; On Entry:
    ;     backLayer, bufferDraw, terrainOrigin and zVramH are inputs
    ldy #8                                                            ; 776b: a0 08        .
    lda #$ac ; ','                                                    ; 776d: a9 ac       ),
    ldx backLayer                                                     ; 776f: a6 8f       &.
    jsr drawClearRows                                                 ; 7771: 20 ff 79    ...
    lda terrainOrigin                                                 ; 7774: a5 7e       %.
    lsr                                                               ; 7776: 4a          .
    sta zScreenCol                                                    ; 7777: 85 53       ..
    ldy bufferDraw                                                    ; 7779: a4 87       $.
    dey                                                               ; 777b: 88          .
    lda lb422,y                                                       ; 777c: b9 22 b4    9.4
    sta tempBlock+2                                                   ; 777f: 85 58       ..
    lda lb322,y                                                       ; 7781: b9 22 b3    9.3
    sta tempBlock+3                                                   ; 7784: 85 59       ..
    iny                                                               ; 7786: c8          H
    sty tempBlock+1                                                   ; 7787: 84 57       ..
; $7789 referenced 1 time by $77d8
c7789
    lda #0                                                            ; 7789: a9 00       ).
    sta tempBlock+4                                                   ; 778b: 85 5a       ..
    lda lb422,y                                                       ; 778d: b9 22 b4    9.4
    ldy tempBlock+2                                                   ; 7790: a4 58       $.
    sta tempBlock+2                                                   ; 7792: 85 58       ..
    jsr terrainDrawLeftColumn                                         ; 7794: 20 dc 77    .\.
    inc tempBlock+4                                                   ; 7797: e6 5a       f.
    ldy tempBlock+1                                                   ; 7799: a4 57       $.
    lda lb322,y                                                       ; 779b: b9 22 b3    9.3
    ldy tempBlock+3                                                   ; 779e: a4 59       $.
    sta tempBlock+3                                                   ; 77a0: 85 59       ..
    cmp #9                                                            ; 77a2: c9 09       I.
    bcc c77a9                                                         ; 77a4: 90 03       ..
    jsr terrainDrawLeftColumn                                         ; 77a6: 20 dc 77    .\.
; $77a9 referenced 1 time by $77a4
c77a9
    lda #0                                                            ; 77a9: a9 00       ).
    sta tempBlock+4                                                   ; 77ab: 85 5a       ..
    inc tempBlock+1                                                   ; 77ad: e6 57       f.
    ldy tempBlock+1                                                   ; 77af: a4 57       $.
    lda lb422,y                                                       ; 77b1: b9 22 b4    9.4
    ldy tempBlock+2                                                   ; 77b4: a4 58       $.
    sta tempBlock+2                                                   ; 77b6: 85 58       ..
    jsr terrainDrawRightColumn                                        ; 77b8: 20 9f 78    ...
    inc tempBlock+4                                                   ; 77bb: e6 5a       f.
    ldy tempBlock+1                                                   ; 77bd: a4 57       $.
    lda lb322,y                                                       ; 77bf: b9 22 b3    9.3
    ldy tempBlock+3                                                   ; 77c2: a4 59       $.
    sta tempBlock+3                                                   ; 77c4: 85 59       ..
    cmp #9                                                            ; 77c6: c9 09       I.
    bcc c77cd                                                         ; 77c8: 90 03       ..
    jsr terrainDrawRightColumn                                        ; 77ca: 20 9f 78    ...
; $77cd referenced 1 time by $77c8
c77cd
    ldy tempBlock+1                                                   ; 77cd: a4 57       $.
    cpy bufferInsert                                                  ; 77cf: c4 86       D.
    beq c77da                                                         ; 77d1: f0 07       p.
    iny                                                               ; 77d3: c8          H
    sty tempBlock+1                                                   ; 77d4: 84 57       ..
    inc zScreenCol                                                    ; 77d6: e6 53       f.
    bne c7789                                                         ; 77d8: d0 af       P/
; $77da referenced 1 time by $77d1
c77da
    clc                                                               ; 77da: 18          .
    rts                                                               ; 77db: 60          .

; $77dc referenced 2 times by $7794, $77a6
terrainDrawLeftColumn
    ; On Entry:
    ;     A and Y are inputs
    ;     tempBlock+4, zScreenCol and zVramH are inputs
    sty tempBlock+5                                                   ; 77dc: 84 5b       ..
    sec                                                               ; 77de: 38          .
    sbc tempBlock+5                                                   ; 77df: e5 5b       e.
    tax                                                               ; 77e1: aa          *
    bcs c7832                                                         ; 77e2: b0 4e       0.
    ; Set l77f7 to lac23,Y:lab63,Y + zVramH:zScreenCol (16 bits)
    lda lab63,y                                                       ; 77e4: b9 63 ab    9.+
    adc zScreenCol                                                    ; 77e7: 65 53       ..
    sta l77f7                                                         ; 77e9: 8d f7 77    .w.
    lda lac23,y                                                       ; 77ec: b9 23 ac    9.,
    adc zVramH                                                        ; 77ef: 65 52       ..
    sta l77f8                                                         ; 77f1: 8d f8 77    .x.
    lda #3                                                            ; 77f4: a9 03       ).
c77f6
l77f7 equ c77f6+1
l77f8 equ c77f6+2
    sta lffff                                                         ; 77f6: 8d ff ff    ...
; $77f7 referenced 1 time by $77e9
; $77f8 referenced 1 time by $77f1
    dey                                                               ; 77f9: 88          .
    inx                                                               ; 77fa: e8          h
    beq c7816                                                         ; 77fb: f0 19       p.
; $77fd referenced 1 time by $7814
loop_c77fd
    lda lab63,y                                                       ; 77fd: b9 63 ab    9.+
    adc zScreenCol                                                    ; 7800: 65 53       ..
    sta l7810                                                         ; 7802: 8d 10 78    ...
    lda lac23,y                                                       ; 7805: b9 23 ac    9.,
    adc zVramH                                                        ; 7808: 65 52       ..
    sta l7811                                                         ; 780a: 8d 11 78    ...
    lda #4                                                            ; 780d: a9 04       ).
c780f
l7810 equ c780f+1
l7811 equ c780f+2
    sta lffff                                                         ; 780f: 8d ff ff    ...
; $7810 referenced 1 time by $7802
; $7811 referenced 1 time by $780a
    dey                                                               ; 7812: 88          .
    inx                                                               ; 7813: e8          h
    bne loop_c77fd                                                    ; 7814: d0 e7       Pg
; $7816 referenced 1 time by $77fb
c7816
    lda lab63,y                                                       ; 7816: b9 63 ab    9.+
    adc zScreenCol                                                    ; 7819: 65 53       ..
    sta l7829                                                         ; 781b: 8d 29 78    ...
    lda lac23,y                                                       ; 781e: b9 23 ac    9.,
    adc zVramH                                                        ; 7821: 65 52       ..
    sta l782a                                                         ; 7823: 8d 2a 78    ...
    lda #8                                                            ; 7826: a9 08       ).
c7828
l7829 equ c7828+1
l782a equ c7828+2
    sta lffff                                                         ; 7828: 8d ff ff    ...
; $7829 referenced 1 time by $781b
; $782a referenced 1 time by $7823
    lda #$ff                                                          ; 782b: a9 ff       ).
    ldx tempBlock+4                                                   ; 782d: a6 5a       &.
    sta tempBlock+6,x                                                 ; 782f: 95 5c       ..
    rts                                                               ; 7831: 60          .

; $7832 referenced 1 time by $77e2
c7832
    clc                                                               ; 7832: 18          .
    beq c7883                                                         ; 7833: f0 4e       p.
    ; Set l7848 to lac23,Y:lab63,Y + zVramH:zScreenCol (16 bits)
    lda lab63,y                                                       ; 7835: b9 63 ab    9.+
    adc zScreenCol                                                    ; 7838: 65 53       ..
    sta l7848                                                         ; 783a: 8d 48 78    ...
    lda lac23,y                                                       ; 783d: b9 23 ac    9.,
    adc zVramH                                                        ; 7840: 65 52       ..
    sta l7849                                                         ; 7842: 8d 49 78    ...
    lda #3                                                            ; 7845: a9 03       ).
c7847
l7848 equ c7847+1
l7849 equ c7847+2
    sta lffff                                                         ; 7847: 8d ff ff    ...
; $7848 referenced 1 time by $783a
; $7849 referenced 1 time by $7842
    iny                                                               ; 784a: c8          H
    dex                                                               ; 784b: ca          J
    beq c7867                                                         ; 784c: f0 19       p.
; $784e referenced 1 time by $7865
loop_c784e
    lda lab63,y                                                       ; 784e: b9 63 ab    9.+
    adc zScreenCol                                                    ; 7851: 65 53       ..
    sta l7861                                                         ; 7853: 8d 61 78    ...
    lda lac23,y                                                       ; 7856: b9 23 ac    9.,
    adc zVramH                                                        ; 7859: 65 52       ..
    sta l7862                                                         ; 785b: 8d 62 78    ...
    lda #4                                                            ; 785e: a9 04       ).
c7860
l7861 equ c7860+1
l7862 equ c7860+2
    sta lffff                                                         ; 7860: 8d ff ff    ...
; $7861 referenced 1 time by $7853
; $7862 referenced 1 time by $785b
    iny                                                               ; 7863: c8          H
    dex                                                               ; 7864: ca          J
    bne loop_c784e                                                    ; 7865: d0 e7       Pg
; $7867 referenced 1 time by $784c
c7867
    lda lab63,y                                                       ; 7867: b9 63 ab    9.+
    adc zScreenCol                                                    ; 786a: 65 53       ..
    sta l787a                                                         ; 786c: 8d 7a 78    ...
    lda lac23,y                                                       ; 786f: b9 23 ac    9.,
    adc zVramH                                                        ; 7872: 65 52       ..
    sta l787b                                                         ; 7874: 8d 7b 78    ...
    lda #8                                                            ; 7877: a9 08       ).
c7879
l787a equ c7879+1
l787b equ c7879+2
    sta lffff                                                         ; 7879: 8d ff ff    ...
; $787a referenced 1 time by $786c
; $787b referenced 1 time by $7874
    lda #1                                                            ; 787c: a9 01       ).
    ldx tempBlock+4                                                   ; 787e: a6 5a       &.
    sta tempBlock+6,x                                                 ; 7880: 95 5c       ..
    rts                                                               ; 7882: 60          .

; $7883 referenced 1 time by $7833
c7883
    ; Set l7896 to lac23,Y:lab63,Y + zVramH:zScreenCol (16 bits)
    lda lab63,y                                                       ; 7883: b9 63 ab    9.+
    adc zScreenCol                                                    ; 7886: 65 53       ..
    sta l7896                                                         ; 7888: 8d 96 78    ...
    lda lac23,y                                                       ; 788b: b9 23 ac    9.,
    adc zVramH                                                        ; 788e: 65 52       ..
    sta l7897                                                         ; 7890: 8d 97 78    ...
    lda #$0f                                                          ; 7893: a9 0f       ).
c7895
l7896 equ c7895+1
l7897 equ c7895+2
    sta lffff                                                         ; 7895: 8d ff ff    ...
; $7896 referenced 1 time by $7888
; $7897 referenced 1 time by $7890
    lda #0                                                            ; 7898: a9 00       ).
    ldx tempBlock+4                                                   ; 789a: a6 5a       &.
    sta tempBlock+6,x                                                 ; 789c: 95 5c       ..
    rts                                                               ; 789e: 60          .

; $789f referenced 2 times by $77b8, $77ca
terrainDrawRightColumn
    ; On Entry:
    ;     tempBlock+4: 0 or 1
    ;     A and Y are inputs
    ;     tempBlock+6, tempBlock+7, zScreenCol and zVramH are inputs
    sty tempBlock+5                                                   ; 789f: 84 5b       ..
    sec                                                               ; 78a1: 38          .
    sbc tempBlock+5                                                   ; 78a2: e5 5b       e.
    tax                                                               ; 78a4: aa          *
    bcc c78aa                                                         ; 78a5: 90 03       ..
    jmp c7936                                                         ; 78a7: 4c 36 79    ...

; $78aa referenced 1 time by $78a5
c78aa
    lda lab63,y                                                       ; 78aa: b9 63 ab    9.+
    adc zScreenCol                                                    ; 78ad: 65 53       ..
    sta l78c3                                                         ; 78af: 8d c3 78    .C.
    sta l78c6                                                         ; 78b2: 8d c6 78    .F.
    lda lac23,y                                                       ; 78b5: b9 23 ac    9.,
    adc zVramH                                                        ; 78b8: 65 52       ..
    sta l78c4                                                         ; 78ba: 8d c4 78    .D.
    sta l78c7                                                         ; 78bd: 8d c7 78    .G.
    lda #$10                                                          ; 78c0: a9 10       ).
c78c2
l78c3 equ c78c2+1
l78c4 equ c78c2+2
    ora lffff                                                         ; 78c2: 0d ff ff    ...
; $78c3 referenced 1 time by $78af
; $78c4 referenced 1 time by $78ba
c78c5
l78c6 equ c78c5+1
l78c7 equ c78c5+2
    sta lffff                                                         ; 78c5: 8d ff ff    ...
; $78c6 referenced 1 time by $78b2
; $78c7 referenced 1 time by $78bd
    dey                                                               ; 78c8: 88          .
    inx                                                               ; 78c9: e8          h
    beq c7917                                                         ; 78ca: f0 4b       p.
    stx tempBlock+8                                                   ; 78cc: 86 5e       ..
    ldx tempBlock+4                                                   ; 78ce: a6 5a       &.
    lda tempBlock+6,x                                                 ; 78d0: b5 5c       5.
    ldx tempBlock+8                                                   ; 78d2: a6 5e       &.
    cmp #1                                                            ; 78d4: c9 01       I.
    bne c78fd                                                         ; 78d6: d0 25       P.
    clc                                                               ; 78d8: 18          .
; $78d9 referenced 1 time by $78f9
c78d9
    lda lab63,y                                                       ; 78d9: b9 63 ab    9.+
    adc zScreenCol                                                    ; 78dc: 65 53       ..
    sta l78f2                                                         ; 78de: 8d f2 78    .r.
    sta l78f5                                                         ; 78e1: 8d f5 78    .u.
    lda lac23,y                                                       ; 78e4: b9 23 ac    9.,
    adc zVramH                                                        ; 78e7: 65 52       ..
    sta l78f3                                                         ; 78e9: 8d f3 78    .s.
    sta l78f6                                                         ; 78ec: 8d f6 78    .v.
    lda #$20                                                          ; 78ef: a9 20       ).
c78f1
l78f2 equ c78f1+1
l78f3 equ c78f1+2
    ora lffff                                                         ; 78f1: 0d ff ff    ...
; $78f2 referenced 1 time by $78de
; $78f3 referenced 1 time by $78e9
c78f4
l78f5 equ c78f4+1
l78f6 equ c78f4+2
    sta lffff                                                         ; 78f4: 8d ff ff    ...
; $78f5 referenced 1 time by $78e1
; $78f6 referenced 1 time by $78ec
    dey                                                               ; 78f7: 88          .
    inx                                                               ; 78f8: e8          h
    bne c78d9                                                         ; 78f9: d0 de       P^
    beq c7917                                                         ; 78fb: f0 1a       p.  ; ALWAYS branch

; $78fd referenced 1 time by $78d6
c78fd
    ; Set l7911 to lac23,Y:lab63,Y + zVramH:zScreenCol (16 bits)
    clc                                                               ; 78fd: 18          .
; $78fe referenced 1 time by $7915
loop_c78fe
    lda lab63,y                                                       ; 78fe: b9 63 ab    9.+
    adc zScreenCol                                                    ; 7901: 65 53       ..
    sta l7911                                                         ; 7903: 8d 11 79    ...
    lda lac23,y                                                       ; 7906: b9 23 ac    9.,
    adc zVramH                                                        ; 7909: 65 52       ..
    sta l7912                                                         ; 790b: 8d 12 79    ...
    lda #$20                                                          ; 790e: a9 20       ).
c7910
l7911 equ c7910+1
l7912 equ c7910+2
    sta lffff                                                         ; 7910: 8d ff ff    ...
; $7911 referenced 1 time by $7903
; $7912 referenced 1 time by $790b
    dey                                                               ; 7913: 88          .
    inx                                                               ; 7914: e8          h
    bne loop_c78fe                                                    ; 7915: d0 e7       Pg
; $7917 referenced 2 times by $78ca, $78fb
c7917
    lda lab63,y                                                       ; 7917: b9 63 ab    9.+
    adc zScreenCol                                                    ; 791a: 65 53       ..
    sta l7930                                                         ; 791c: 8d 30 79    ...
    sta l7933                                                         ; 791f: 8d 33 79    ...
    lda lac23,y                                                       ; 7922: b9 23 ac    9.,
    adc zVramH                                                        ; 7925: 65 52       ..
    sta l7931                                                         ; 7927: 8d 31 79    ...
    sta l7934                                                         ; 792a: 8d 34 79    ...
    lda #$40                                                          ; 792d: a9 40       ).
c792f
l7930 equ c792f+1
l7931 equ c792f+2
    ora lffff                                                         ; 792f: 0d ff ff    ...
; $7930 referenced 1 time by $791c
; $7931 referenced 1 time by $7927
c7932
l7933 equ c7932+1
l7934 equ c7932+2
    sta lffff                                                         ; 7932: 8d ff ff    ...
; $7933 referenced 1 time by $791f
; $7934 referenced 1 time by $792a
    rts                                                               ; 7935: 60          .

; $7936 referenced 1 time by $78a7
c7936
    clc                                                               ; 7936: 18          .
    bne c793c                                                         ; 7937: d0 03       P.
    jmp c79c8                                                         ; 7939: 4c c8 79    .H.

; $793c referenced 1 time by $7937
c793c
    lda lab63,y                                                       ; 793c: b9 63 ab    9.+
    adc zScreenCol                                                    ; 793f: 65 53       ..
    sta l7955                                                         ; 7941: 8d 55 79    ...
    sta l7958                                                         ; 7944: 8d 58 79    ...
    lda lac23,y                                                       ; 7947: b9 23 ac    9.,
    adc zVramH                                                        ; 794a: 65 52       ..
    sta l7956                                                         ; 794c: 8d 56 79    ...
    sta l7959                                                         ; 794f: 8d 59 79    ...
    lda #$10                                                          ; 7952: a9 10       ).
c7954
l7955 equ c7954+1
l7956 equ c7954+2
    ora lffff                                                         ; 7954: 0d ff ff    ...
; $7955 referenced 1 time by $7941
; $7956 referenced 1 time by $794c
c7957
l7958 equ c7957+1
l7959 equ c7957+2
    sta lffff                                                         ; 7957: 8d ff ff    ...
; $7958 referenced 1 time by $7944
; $7959 referenced 1 time by $794f
    iny                                                               ; 795a: c8          H
    dex                                                               ; 795b: ca          J
    beq c79a9                                                         ; 795c: f0 4b       p.
    stx tempBlock+8                                                   ; 795e: 86 5e       ..
    ldx tempBlock+4                                                   ; 7960: a6 5a       &.
    lda tempBlock+6,x                                                 ; 7962: b5 5c       5.
    ldx tempBlock+8                                                   ; 7964: a6 5e       &.
    cmp #$ff                                                          ; 7966: c9 ff       I.
    bne c798f                                                         ; 7968: d0 25       P.
    clc                                                               ; 796a: 18          .
; $796b referenced 1 time by $798b
c796b
    lda lab63,y                                                       ; 796b: b9 63 ab    9.+
    adc zScreenCol                                                    ; 796e: 65 53       ..
    sta l7984                                                         ; 7970: 8d 84 79    ...
    sta l7987                                                         ; 7973: 8d 87 79    ...
    lda lac23,y                                                       ; 7976: b9 23 ac    9.,
    adc zVramH                                                        ; 7979: 65 52       ..
    sta l7985                                                         ; 797b: 8d 85 79    ...
    sta l7988                                                         ; 797e: 8d 88 79    ...
    lda #$20                                                          ; 7981: a9 20       ).
c7983
l7984 equ c7983+1
l7985 equ c7983+2
    ora lffff                                                         ; 7983: 0d ff ff    ...
; $7984 referenced 1 time by $7970
; $7985 referenced 1 time by $797b
c7986
l7987 equ c7986+1
l7988 equ c7986+2
    sta lffff                                                         ; 7986: 8d ff ff    ...
; $7987 referenced 1 time by $7973
; $7988 referenced 1 time by $797e
    iny                                                               ; 7989: c8          H
    dex                                                               ; 798a: ca          J
    bne c796b                                                         ; 798b: d0 de       P^
    beq c79a9                                                         ; 798d: f0 1a       p.  ; ALWAYS branch

; $798f referenced 1 time by $7968
c798f
    ; Set l79a3 to lac23,Y:lab63,Y + zVramH:zScreenCol (16 bits)
    clc                                                               ; 798f: 18          .
; $7990 referenced 1 time by $79a7
loop_c7990
    lda lab63,y                                                       ; 7990: b9 63 ab    9.+
    adc zScreenCol                                                    ; 7993: 65 53       ..
    sta l79a3                                                         ; 7995: 8d a3 79    .#.
    lda lac23,y                                                       ; 7998: b9 23 ac    9.,
    adc zVramH                                                        ; 799b: 65 52       ..
    sta l79a4                                                         ; 799d: 8d a4 79    .$.
    lda #$20                                                          ; 79a0: a9 20       ).
c79a2
l79a3 equ c79a2+1
l79a4 equ c79a2+2
    sta lffff                                                         ; 79a2: 8d ff ff    ...
; $79a3 referenced 1 time by $7995
; $79a4 referenced 1 time by $799d
    iny                                                               ; 79a5: c8          H
    dex                                                               ; 79a6: ca          J
    bne loop_c7990                                                    ; 79a7: d0 e7       Pg
; $79a9 referenced 2 times by $795c, $798d
c79a9
    lda lab63,y                                                       ; 79a9: b9 63 ab    9.+
    adc zScreenCol                                                    ; 79ac: 65 53       ..
    sta l79c2                                                         ; 79ae: 8d c2 79    .B.
    sta l79c5                                                         ; 79b1: 8d c5 79    .E.
    lda lac23,y                                                       ; 79b4: b9 23 ac    9.,
    adc zVramH                                                        ; 79b7: 65 52       ..
    sta l79c3                                                         ; 79b9: 8d c3 79    .C.
    sta l79c6                                                         ; 79bc: 8d c6 79    .F.
    lda #$40                                                          ; 79bf: a9 40       ).
c79c1
l79c2 equ c79c1+1
l79c3 equ c79c1+2
    ora lffff                                                         ; 79c1: 0d ff ff    ...
; $79c2 referenced 1 time by $79ae
; $79c3 referenced 1 time by $79b9
c79c4
l79c5 equ c79c4+1
l79c6 equ c79c4+2
    sta lffff                                                         ; 79c4: 8d ff ff    ...
; $79c5 referenced 1 time by $79b1
; $79c6 referenced 1 time by $79bc
    rts                                                               ; 79c7: 60          .

; $79c8 referenced 1 time by $7939
c79c8
    lda lab63,y                                                       ; 79c8: b9 63 ab    9.+
    adc zScreenCol                                                    ; 79cb: 65 53       ..
    sta l79e1                                                         ; 79cd: 8d e1 79    .a.
    sta l79e4                                                         ; 79d0: 8d e4 79    .d.
    lda lac23,y                                                       ; 79d3: b9 23 ac    9.,
    adc zVramH                                                        ; 79d6: 65 52       ..
    sta l79e2                                                         ; 79d8: 8d e2 79    .b.
    sta l79e5                                                         ; 79db: 8d e5 79    .e.
    lda #$70                                                          ; 79de: a9 70       ).
c79e0
l79e1 equ c79e0+1
l79e2 equ c79e0+2
    ora lffff                                                         ; 79e0: 0d ff ff    ...
; $79e1 referenced 1 time by $79cd
; $79e2 referenced 1 time by $79d8
c79e3
l79e4 equ c79e3+1
l79e5 equ c79e3+2
    sta lffff                                                         ; 79e3: 8d ff ff    ...
; $79e4 referenced 1 time by $79d0
; $79e5 referenced 1 time by $79db
    rts                                                               ; 79e6: 60          .

; $79e7 referenced 21 times by $62b5, $6378, $64a1, $6616, $66d5, $6877, $6892, $691c, $69ab, $6ab6, $6bf8, $6cde, $6d8b, $6e1b, $70e0, $70fd, $714f, $7235, $7621, $7688, $864a
drawPresent
    ; On Entry:
    ;     backLayer is an input
    ; On Exit:
    ;     C is preserved
    lda backLayer                                                     ; 79e7: a5 8f       %.
    eor #1                                                            ; 79e9: 49 01       ..
    sta backLayer                                                     ; 79eb: 85 8f       ..
    beq c79f7                                                         ; 79ed: f0 08       p.
    bit TXTPAGE1                                                      ; 79ef: 2c 54 c0    ..@ ; Show page 1
    lda #$40                                                          ; 79f2: a9 40       ).
    sta zVramH                                                        ; 79f4: 85 52       ..
    rts                                                               ; 79f6: 60          .

; $79f7 referenced 1 time by $79ed
c79f7
    bit TXTPAGE2                                                      ; 79f7: 2c 55 c0    ..@ ; Show page 2
    lda #$20                                                          ; 79fa: a9 20       ).
    sta zVramH                                                        ; 79fc: 85 52       ..
    rts                                                               ; 79fe: 60          .

; $79ff referenced 1 time by $7771
drawClearRows
    ; On Entry:
    ;     backLayer is an input
    lda #0                                                            ; 79ff: a9 00       ).
    ldx #$20                                                          ; 7a01: a2 20       ".
    ldy backLayer                                                     ; 7a03: a4 8f       $.
    beq c7a0a                                                         ; 7a05: f0 03       p.
    jmp c7c21                                                         ; 7a07: 4c 21 7c    ...

; $7a0a referenced 2 times by $7a05, $7c1d
c7a0a
    sta l2084,x                                                       ; 7a0a: 9d 84 20    ... ; A=0
    sta l2484,x                                                       ; 7a0d: 9d 84 24    ...
    sta l2884,x                                                       ; 7a10: 9d 84 28    ...
    sta l2c84,x                                                       ; 7a13: 9d 84 2c    ...
    sta l3084,x                                                       ; 7a16: 9d 84 30    ...
    sta l3484,x                                                       ; 7a19: 9d 84 34    ...
    sta l3884,x                                                       ; 7a1c: 9d 84 38    ...
    sta l3c84,x                                                       ; 7a1f: 9d 84 3c    ...
    sta l2104,x                                                       ; 7a22: 9d 04 21    ...
    sta l2504,x                                                       ; 7a25: 9d 04 25    ...
    sta l2904,x                                                       ; 7a28: 9d 04 29    ...
    sta l2d04,x                                                       ; 7a2b: 9d 04 2d    ...
    sta l3104,x                                                       ; 7a2e: 9d 04 31    ...
    sta l3504,x                                                       ; 7a31: 9d 04 35    ...
    sta l3904,x                                                       ; 7a34: 9d 04 39    ...
    sta l3d04,x                                                       ; 7a37: 9d 04 3d    ...
    sta l2184,x                                                       ; 7a3a: 9d 84 21    ...
    sta l2584,x                                                       ; 7a3d: 9d 84 25    ...
    sta l2984,x                                                       ; 7a40: 9d 84 29    ...
    sta l2d84,x                                                       ; 7a43: 9d 84 2d    ...
    sta l3184,x                                                       ; 7a46: 9d 84 31    ...
    sta l3584,x                                                       ; 7a49: 9d 84 35    ...
    sta l3984,x                                                       ; 7a4c: 9d 84 39    ...
    sta l3d84,x                                                       ; 7a4f: 9d 84 3d    ...
    sta l2204,x                                                       ; 7a52: 9d 04 22    ...
    sta l2604,x                                                       ; 7a55: 9d 04 26    ...
    sta l2a04,x                                                       ; 7a58: 9d 04 2a    ...
    sta l2e04,x                                                       ; 7a5b: 9d 04 2e    ...
    sta l3204,x                                                       ; 7a5e: 9d 04 32    ...
    sta l3604,x                                                       ; 7a61: 9d 04 36    ...
    sta l3a04,x                                                       ; 7a64: 9d 04 3a    ...
    sta l3e04,x                                                       ; 7a67: 9d 04 3e    ...
    sta l2284,x                                                       ; 7a6a: 9d 84 22    ...
    sta l2684,x                                                       ; 7a6d: 9d 84 26    ...
    sta l2a84,x                                                       ; 7a70: 9d 84 2a    ...
    sta l2e84,x                                                       ; 7a73: 9d 84 2e    ...
    sta l3284,x                                                       ; 7a76: 9d 84 32    ...
    sta l3684,x                                                       ; 7a79: 9d 84 36    ...
    sta l3a84,x                                                       ; 7a7c: 9d 84 3a    ...
    sta l3e84,x                                                       ; 7a7f: 9d 84 3e    ...
    sta l2304,x                                                       ; 7a82: 9d 04 23    ...
    sta l2704,x                                                       ; 7a85: 9d 04 27    ...
    sta l2b04,x                                                       ; 7a88: 9d 04 2b    ...
    sta l2f04,x                                                       ; 7a8b: 9d 04 2f    ...
    sta l3304,x                                                       ; 7a8e: 9d 04 33    ...
    sta l3704,x                                                       ; 7a91: 9d 04 37    ...
    sta l3b04,x                                                       ; 7a94: 9d 04 3b    ...
    sta l3f04,x                                                       ; 7a97: 9d 04 3f    ...
    sta l2384,x                                                       ; 7a9a: 9d 84 23    ...
    sta l2784,x                                                       ; 7a9d: 9d 84 27    ...
    sta l2b84,x                                                       ; 7aa0: 9d 84 2b    ...
    sta l2f84,x                                                       ; 7aa3: 9d 84 2f    ...
    sta l3384,x                                                       ; 7aa6: 9d 84 33    ...
    sta l3784,x                                                       ; 7aa9: 9d 84 37    ...
    sta l3b84,x                                                       ; 7aac: 9d 84 3b    ...
    sta l3f84,x                                                       ; 7aaf: 9d 84 3f    ...
    sta l202c,x                                                       ; 7ab2: 9d 2c 20    ...
    sta l242c,x                                                       ; 7ab5: 9d 2c 24    ...
    sta l282c,x                                                       ; 7ab8: 9d 2c 28    ...
    sta l2c2c,x                                                       ; 7abb: 9d 2c 2c    ...
    sta l302c,x                                                       ; 7abe: 9d 2c 30    ...
    sta l342c,x                                                       ; 7ac1: 9d 2c 34    ...
    sta l382c,x                                                       ; 7ac4: 9d 2c 38    ...
    sta l3c2c,x                                                       ; 7ac7: 9d 2c 3c    ...
    sta l20ac,x                                                       ; 7aca: 9d ac 20    .,.
    sta l24ac,x                                                       ; 7acd: 9d ac 24    .,.
    sta l28ac,x                                                       ; 7ad0: 9d ac 28    .,.
    sta l2cac,x                                                       ; 7ad3: 9d ac 2c    .,.
    sta l30ac,x                                                       ; 7ad6: 9d ac 30    .,.
    sta l34ac,x                                                       ; 7ad9: 9d ac 34    .,.
    sta l38ac,x                                                       ; 7adc: 9d ac 38    .,.
    sta l3cac,x                                                       ; 7adf: 9d ac 3c    .,.
    sta l212c,x                                                       ; 7ae2: 9d 2c 21    ...
    sta l252c,x                                                       ; 7ae5: 9d 2c 25    ...
    sta l292c,x                                                       ; 7ae8: 9d 2c 29    ...
    sta l2d2c,x                                                       ; 7aeb: 9d 2c 2d    ...
    sta l312c,x                                                       ; 7aee: 9d 2c 31    ...
    sta l352c,x                                                       ; 7af1: 9d 2c 35    ...
    sta l392c,x                                                       ; 7af4: 9d 2c 39    ...
    sta l3d2c,x                                                       ; 7af7: 9d 2c 3d    ...
    sta l21ac,x                                                       ; 7afa: 9d ac 21    .,.
    sta l25ac,x                                                       ; 7afd: 9d ac 25    .,.
    sta l29ac,x                                                       ; 7b00: 9d ac 29    .,.
    sta l2dac,x                                                       ; 7b03: 9d ac 2d    .,.
    sta l31ac,x                                                       ; 7b06: 9d ac 31    .,.
    sta l35ac,x                                                       ; 7b09: 9d ac 35    .,.
    sta l39ac,x                                                       ; 7b0c: 9d ac 39    .,.
    sta l3dac,x                                                       ; 7b0f: 9d ac 3d    .,.
    sta l222c,x                                                       ; 7b12: 9d 2c 22    ...
    sta l262c,x                                                       ; 7b15: 9d 2c 26    ...
    sta l2a2c,x                                                       ; 7b18: 9d 2c 2a    ...
    sta l2e2c,x                                                       ; 7b1b: 9d 2c 2e    ...
    sta l322c,x                                                       ; 7b1e: 9d 2c 32    ...
    sta l362c,x                                                       ; 7b21: 9d 2c 36    ...
    sta l3a2c,x                                                       ; 7b24: 9d 2c 3a    ...
    sta l3e2c,x                                                       ; 7b27: 9d 2c 3e    ...
    sta l22ac,x                                                       ; 7b2a: 9d ac 22    .,.
    sta l26ac,x                                                       ; 7b2d: 9d ac 26    .,.
    sta l2aac,x                                                       ; 7b30: 9d ac 2a    .,.
    sta l2eac,x                                                       ; 7b33: 9d ac 2e    .,.
    sta l32ac,x                                                       ; 7b36: 9d ac 32    .,.
    sta l36ac,x                                                       ; 7b39: 9d ac 36    .,.
    sta l3aac,x                                                       ; 7b3c: 9d ac 3a    .,.
    sta l3eac,x                                                       ; 7b3f: 9d ac 3e    .,.
    sta l232c,x                                                       ; 7b42: 9d 2c 23    ...
    sta l272c,x                                                       ; 7b45: 9d 2c 27    ...
    sta l2b2c,x                                                       ; 7b48: 9d 2c 2b    ...
    sta l2f2c,x                                                       ; 7b4b: 9d 2c 2f    ...
    sta l332c,x                                                       ; 7b4e: 9d 2c 33    ...
    sta l372c,x                                                       ; 7b51: 9d 2c 37    ...
    sta l3b2c,x                                                       ; 7b54: 9d 2c 3b    ...
    sta l3f2c,x                                                       ; 7b57: 9d 2c 3f    ...
    sta l23ac,x                                                       ; 7b5a: 9d ac 23    .,.
    sta l27ac,x                                                       ; 7b5d: 9d ac 27    .,.
    sta l2bac,x                                                       ; 7b60: 9d ac 2b    .,.
    sta l2fac,x                                                       ; 7b63: 9d ac 2f    .,.
    sta l33ac,x                                                       ; 7b66: 9d ac 33    .,.
    sta l37ac,x                                                       ; 7b69: 9d ac 37    .,.
    sta l3bac,x                                                       ; 7b6c: 9d ac 3b    .,.
    sta l3fac,x                                                       ; 7b6f: 9d ac 3f    .,.
    sta l2054,x                                                       ; 7b72: 9d 54 20    ...
    sta l2454,x                                                       ; 7b75: 9d 54 24    ...
    sta l2854,x                                                       ; 7b78: 9d 54 28    ...
    sta l2c54,x                                                       ; 7b7b: 9d 54 2c    ...
    sta l3054,x                                                       ; 7b7e: 9d 54 30    ...
    sta l3454,x                                                       ; 7b81: 9d 54 34    ...
    sta l3854,x                                                       ; 7b84: 9d 54 38    ...
    sta l3c54,x                                                       ; 7b87: 9d 54 3c    ...
    sta l20d4,x                                                       ; 7b8a: 9d d4 20    .T.
    sta l24d4,x                                                       ; 7b8d: 9d d4 24    .T.
    sta l28d4,x                                                       ; 7b90: 9d d4 28    .T.
    sta l2cd4,x                                                       ; 7b93: 9d d4 2c    .T.
    sta l30d4,x                                                       ; 7b96: 9d d4 30    .T.
    sta l34d4,x                                                       ; 7b99: 9d d4 34    .T.
    sta l38d4,x                                                       ; 7b9c: 9d d4 38    .T.
    sta l3cd4,x                                                       ; 7b9f: 9d d4 3c    .T.
    sta l2154,x                                                       ; 7ba2: 9d 54 21    ...
    sta l2554,x                                                       ; 7ba5: 9d 54 25    ...
    sta l2954,x                                                       ; 7ba8: 9d 54 29    ...
    sta l2d54,x                                                       ; 7bab: 9d 54 2d    ...
    sta l3154,x                                                       ; 7bae: 9d 54 31    ...
    sta l3554,x                                                       ; 7bb1: 9d 54 35    ...
    sta l3954,x                                                       ; 7bb4: 9d 54 39    ...
    sta l3d54,x                                                       ; 7bb7: 9d 54 3d    ...
    sta l21d4,x                                                       ; 7bba: 9d d4 21    .T.
    sta l25d4,x                                                       ; 7bbd: 9d d4 25    .T.
    sta l29d4,x                                                       ; 7bc0: 9d d4 29    .T.
    sta l2dd4,x                                                       ; 7bc3: 9d d4 2d    .T.
    sta l31d4,x                                                       ; 7bc6: 9d d4 31    .T.
    sta l35d4,x                                                       ; 7bc9: 9d d4 35    .T.
    sta l39d4,x                                                       ; 7bcc: 9d d4 39    .T.
    sta l3dd4,x                                                       ; 7bcf: 9d d4 3d    .T.
    sta l2254,x                                                       ; 7bd2: 9d 54 22    ...
    sta l2654,x                                                       ; 7bd5: 9d 54 26    ...
    sta l2a54,x                                                       ; 7bd8: 9d 54 2a    ...
    sta l2e54,x                                                       ; 7bdb: 9d 54 2e    ...
    sta l3254,x                                                       ; 7bde: 9d 54 32    ...
    sta l3654,x                                                       ; 7be1: 9d 54 36    ...
    sta l3a54,x                                                       ; 7be4: 9d 54 3a    ...
    sta l3e54,x                                                       ; 7be7: 9d 54 3e    ...
    sta l22d4,x                                                       ; 7bea: 9d d4 22    .T.
    sta l26d4,x                                                       ; 7bed: 9d d4 26    .T.
    sta l2ad4,x                                                       ; 7bf0: 9d d4 2a    .T.
    sta l2ed4,x                                                       ; 7bf3: 9d d4 2e    .T.
    sta l32d4,x                                                       ; 7bf6: 9d d4 32    .T.
    sta l36d4,x                                                       ; 7bf9: 9d d4 36    .T.
    sta l3ad4,x                                                       ; 7bfc: 9d d4 3a    .T.
    sta l3ed4,x                                                       ; 7bff: 9d d4 3e    .T.
    sta l2354,x                                                       ; 7c02: 9d 54 23    ...
    sta l2754,x                                                       ; 7c05: 9d 54 27    ...
    sta l2b54,x                                                       ; 7c08: 9d 54 2b    ...
    sta l2f54,x                                                       ; 7c0b: 9d 54 2f    ...
    sta l3354,x                                                       ; 7c0e: 9d 54 33    ...
    sta l3754,x                                                       ; 7c11: 9d 54 37    ...
    sta l3b54,x                                                       ; 7c14: 9d 54 3b    ...
    sta l3f54,x                                                       ; 7c17: 9d 54 3f    ...
    dex                                                               ; 7c1a: ca          J
    bmi return_17                                                     ; 7c1b: 30 03       ..
    jmp c7a0a                                                         ; 7c1d: 4c 0a 7a    ...

; $7c20 referenced 1 time by $7c1b
return_17
    rts                                                               ; 7c20: 60          .

; $7c21 referenced 2 times by $7a07, $7e34
c7c21
    sta l4084,x                                                       ; 7c21: 9d 84 40    ... ; A=0
    sta l4484,x                                                       ; 7c24: 9d 84 44    ...
    sta l4884,x                                                       ; 7c27: 9d 84 48    ...
    sta l4c84,x                                                       ; 7c2a: 9d 84 4c    ...
    sta l5084,x                                                       ; 7c2d: 9d 84 50    ...
    sta l5484,x                                                       ; 7c30: 9d 84 54    ...
    sta l5884,x                                                       ; 7c33: 9d 84 58    ...
    sta l5c84,x                                                       ; 7c36: 9d 84 5c    ...
    sta l4104,x                                                       ; 7c39: 9d 04 41    ...
    sta l4504,x                                                       ; 7c3c: 9d 04 45    ...
    sta l4904,x                                                       ; 7c3f: 9d 04 49    ...
    sta l4d04,x                                                       ; 7c42: 9d 04 4d    ...
    sta l5104,x                                                       ; 7c45: 9d 04 51    ...
    sta l5504,x                                                       ; 7c48: 9d 04 55    ...
    sta l5904,x                                                       ; 7c4b: 9d 04 59    ...
    sta l5d04,x                                                       ; 7c4e: 9d 04 5d    ...
    sta l4184,x                                                       ; 7c51: 9d 84 41    ...
    sta l4584,x                                                       ; 7c54: 9d 84 45    ...
    sta l4984,x                                                       ; 7c57: 9d 84 49    ...
    sta l4d84,x                                                       ; 7c5a: 9d 84 4d    ...
    sta l5184,x                                                       ; 7c5d: 9d 84 51    ...
    sta l5584,x                                                       ; 7c60: 9d 84 55    ...
    sta l5984,x                                                       ; 7c63: 9d 84 59    ...
    sta l5d84,x                                                       ; 7c66: 9d 84 5d    ...
    sta l4204,x                                                       ; 7c69: 9d 04 42    ...
    sta l4604,x                                                       ; 7c6c: 9d 04 46    ...
    sta l4a04,x                                                       ; 7c6f: 9d 04 4a    ...
    sta l4e04,x                                                       ; 7c72: 9d 04 4e    ...
    sta l5204,x                                                       ; 7c75: 9d 04 52    ...
    sta l5604,x                                                       ; 7c78: 9d 04 56    ...
    sta l5a04,x                                                       ; 7c7b: 9d 04 5a    ...
    sta l5e04,x                                                       ; 7c7e: 9d 04 5e    ...
    sta l4284,x                                                       ; 7c81: 9d 84 42    ...
    sta l4684,x                                                       ; 7c84: 9d 84 46    ...
    sta l4a84,x                                                       ; 7c87: 9d 84 4a    ...
    sta l4e84,x                                                       ; 7c8a: 9d 84 4e    ...
    sta l5284,x                                                       ; 7c8d: 9d 84 52    ...
    sta l5684,x                                                       ; 7c90: 9d 84 56    ...
    sta l5a84,x                                                       ; 7c93: 9d 84 5a    ...
    sta l5e84,x                                                       ; 7c96: 9d 84 5e    ...
    sta l4304,x                                                       ; 7c99: 9d 04 43    ...
    sta l4704,x                                                       ; 7c9c: 9d 04 47    ...
    sta l4b04,x                                                       ; 7c9f: 9d 04 4b    ...
    sta l4f04,x                                                       ; 7ca2: 9d 04 4f    ...
    sta l5304,x                                                       ; 7ca5: 9d 04 53    ...
    sta l5704,x                                                       ; 7ca8: 9d 04 57    ...
    sta l5b04,x                                                       ; 7cab: 9d 04 5b    ...
    sta l5f04,x                                                       ; 7cae: 9d 04 5f    ...
    sta l4384,x                                                       ; 7cb1: 9d 84 43    ...
    sta l4784,x                                                       ; 7cb4: 9d 84 47    ...
    sta l4b84,x                                                       ; 7cb7: 9d 84 4b    ...
    sta l4f84,x                                                       ; 7cba: 9d 84 4f    ...
    sta l5384,x                                                       ; 7cbd: 9d 84 53    ...
    sta l5784,x                                                       ; 7cc0: 9d 84 57    ...
    sta l5b84,x                                                       ; 7cc3: 9d 84 5b    ...
    sta l5f84,x                                                       ; 7cc6: 9d 84 5f    ...
    sta l402c,x                                                       ; 7cc9: 9d 2c 40    ...
    sta l442c,x                                                       ; 7ccc: 9d 2c 44    ...
    sta l482c,x                                                       ; 7ccf: 9d 2c 48    ...
    sta l4c2c,x                                                       ; 7cd2: 9d 2c 4c    ...
    sta l502c,x                                                       ; 7cd5: 9d 2c 50    ...
    sta l542c,x                                                       ; 7cd8: 9d 2c 54    ...
    sta l582c,x                                                       ; 7cdb: 9d 2c 58    ...
    sta l5c2c,x                                                       ; 7cde: 9d 2c 5c    ...
    sta l40ac,x                                                       ; 7ce1: 9d ac 40    .,.
    sta l44ac,x                                                       ; 7ce4: 9d ac 44    .,.
    sta l48ac,x                                                       ; 7ce7: 9d ac 48    .,.
    sta l4cac,x                                                       ; 7cea: 9d ac 4c    .,.
    sta l50ac,x                                                       ; 7ced: 9d ac 50    .,.
    sta l54ac,x                                                       ; 7cf0: 9d ac 54    .,.
    sta l58ac,x                                                       ; 7cf3: 9d ac 58    .,.
    sta l5cac,x                                                       ; 7cf6: 9d ac 5c    .,.
    sta l412c,x                                                       ; 7cf9: 9d 2c 41    ...
    sta l452c,x                                                       ; 7cfc: 9d 2c 45    ...
    sta l492c,x                                                       ; 7cff: 9d 2c 49    ...
    sta l4d2c,x                                                       ; 7d02: 9d 2c 4d    ...
    sta l512c,x                                                       ; 7d05: 9d 2c 51    ...
    sta l552c,x                                                       ; 7d08: 9d 2c 55    ...
    sta l592c,x                                                       ; 7d0b: 9d 2c 59    ...
    sta l5d2c,x                                                       ; 7d0e: 9d 2c 5d    ...
    sta l41ac,x                                                       ; 7d11: 9d ac 41    .,.
    sta l45ac,x                                                       ; 7d14: 9d ac 45    .,.
    sta l49ac,x                                                       ; 7d17: 9d ac 49    .,.
    sta l4dac,x                                                       ; 7d1a: 9d ac 4d    .,.
    sta l51ac,x                                                       ; 7d1d: 9d ac 51    .,.
    sta l55ac,x                                                       ; 7d20: 9d ac 55    .,.
    sta l59ac,x                                                       ; 7d23: 9d ac 59    .,.
    sta l5dac,x                                                       ; 7d26: 9d ac 5d    .,.
    sta l422c,x                                                       ; 7d29: 9d 2c 42    ...
    sta l462c,x                                                       ; 7d2c: 9d 2c 46    ...
    sta l4a2c,x                                                       ; 7d2f: 9d 2c 4a    ...
    sta l4e2c,x                                                       ; 7d32: 9d 2c 4e    ...
    sta l522c,x                                                       ; 7d35: 9d 2c 52    ...
    sta l562c,x                                                       ; 7d38: 9d 2c 56    ...
    sta l5a2c,x                                                       ; 7d3b: 9d 2c 5a    ...
    sta l5e2c,x                                                       ; 7d3e: 9d 2c 5e    ...
    sta l42ac,x                                                       ; 7d41: 9d ac 42    .,.
    sta l46ac,x                                                       ; 7d44: 9d ac 46    .,.
    sta l4aac,x                                                       ; 7d47: 9d ac 4a    .,.
    sta l4eac,x                                                       ; 7d4a: 9d ac 4e    .,.
    sta l52ac,x                                                       ; 7d4d: 9d ac 52    .,.
    sta l56ac,x                                                       ; 7d50: 9d ac 56    .,.
    sta l5aac,x                                                       ; 7d53: 9d ac 5a    .,.
    sta l5eac,x                                                       ; 7d56: 9d ac 5e    .,.
    sta l432c,x                                                       ; 7d59: 9d 2c 43    ...
    sta l472c,x                                                       ; 7d5c: 9d 2c 47    ...
    sta l4b2c,x                                                       ; 7d5f: 9d 2c 4b    ...
    sta l4f2c,x                                                       ; 7d62: 9d 2c 4f    ...
    sta l532c,x                                                       ; 7d65: 9d 2c 53    ...
    sta l572c,x                                                       ; 7d68: 9d 2c 57    ...
    sta l5b2c,x                                                       ; 7d6b: 9d 2c 5b    ...
    sta l5f2c,x                                                       ; 7d6e: 9d 2c 5f    ...
    sta l43ac,x                                                       ; 7d71: 9d ac 43    .,.
    sta l47ac,x                                                       ; 7d74: 9d ac 47    .,.
    sta l4bac,x                                                       ; 7d77: 9d ac 4b    .,.
    sta l4fac,x                                                       ; 7d7a: 9d ac 4f    .,.
    sta l53ac,x                                                       ; 7d7d: 9d ac 53    .,.
    sta l57ac,x                                                       ; 7d80: 9d ac 57    .,.
    sta l5bac,x                                                       ; 7d83: 9d ac 5b    .,.
    sta l5fac,x                                                       ; 7d86: 9d ac 5f    .,.
    sta l4054,x                                                       ; 7d89: 9d 54 40    ...
    sta l4454,x                                                       ; 7d8c: 9d 54 44    ...
    sta l4854,x                                                       ; 7d8f: 9d 54 48    ...
    sta l4c54,x                                                       ; 7d92: 9d 54 4c    ...
    sta l5054,x                                                       ; 7d95: 9d 54 50    ...
    sta l5454,x                                                       ; 7d98: 9d 54 54    ...
    sta l5854,x                                                       ; 7d9b: 9d 54 58    ...
    sta l5c54,x                                                       ; 7d9e: 9d 54 5c    ...
    sta l40d4,x                                                       ; 7da1: 9d d4 40    .T.
    sta l44d4,x                                                       ; 7da4: 9d d4 44    .T.
    sta l48d4,x                                                       ; 7da7: 9d d4 48    .T.
    sta l4cd4,x                                                       ; 7daa: 9d d4 4c    .T.
    sta l50d4,x                                                       ; 7dad: 9d d4 50    .T.
    sta l54d4,x                                                       ; 7db0: 9d d4 54    .T.
    sta l58d4,x                                                       ; 7db3: 9d d4 58    .T.
    sta l5cd4,x                                                       ; 7db6: 9d d4 5c    .T.
    sta l4154,x                                                       ; 7db9: 9d 54 41    ...
    sta l4554,x                                                       ; 7dbc: 9d 54 45    ...
    sta l4954,x                                                       ; 7dbf: 9d 54 49    ...
    sta l4d54,x                                                       ; 7dc2: 9d 54 4d    ...
    sta l5154,x                                                       ; 7dc5: 9d 54 51    ...
    sta l5554,x                                                       ; 7dc8: 9d 54 55    ...
    sta l5954,x                                                       ; 7dcb: 9d 54 59    ...
    sta l5d54,x                                                       ; 7dce: 9d 54 5d    ...
    sta l41d4,x                                                       ; 7dd1: 9d d4 41    .T.
    sta l45d4,x                                                       ; 7dd4: 9d d4 45    .T.
    sta l49d4,x                                                       ; 7dd7: 9d d4 49    .T.
    sta l4dd4,x                                                       ; 7dda: 9d d4 4d    .T.
    sta l51d4,x                                                       ; 7ddd: 9d d4 51    .T.
    sta l55d4,x                                                       ; 7de0: 9d d4 55    .T.
    sta l59d4,x                                                       ; 7de3: 9d d4 59    .T.
    sta l5dd4,x                                                       ; 7de6: 9d d4 5d    .T.
    sta l4254,x                                                       ; 7de9: 9d 54 42    ...
    sta l4654,x                                                       ; 7dec: 9d 54 46    ...
    sta l4a54,x                                                       ; 7def: 9d 54 4a    ...
    sta l4e54,x                                                       ; 7df2: 9d 54 4e    ...
    sta l5254,x                                                       ; 7df5: 9d 54 52    ...
    sta l5654,x                                                       ; 7df8: 9d 54 56    ...
    sta l5a54,x                                                       ; 7dfb: 9d 54 5a    ...
    sta l5e54,x                                                       ; 7dfe: 9d 54 5e    ...
    sta l42d4,x                                                       ; 7e01: 9d d4 42    .T.
    sta l46d4,x                                                       ; 7e04: 9d d4 46    .T.
    sta l4ad4,x                                                       ; 7e07: 9d d4 4a    .T.
    sta l4ed4,x                                                       ; 7e0a: 9d d4 4e    .T.
    sta l52d4,x                                                       ; 7e0d: 9d d4 52    .T.
    sta l56d4,x                                                       ; 7e10: 9d d4 56    .T.
    sta l5ad4,x                                                       ; 7e13: 9d d4 5a    .T.
    sta l5ed4,x                                                       ; 7e16: 9d d4 5e    .T.
    sta l4354,x                                                       ; 7e19: 9d 54 43    ...
    sta l4754,x                                                       ; 7e1c: 9d 54 47    ...
    sta l4b54,x                                                       ; 7e1f: 9d 54 4b    ...
    sta l4f54,x                                                       ; 7e22: 9d 54 4f    ...
    sta l5354,x                                                       ; 7e25: 9d 54 53    ...
    sta l5754,x                                                       ; 7e28: 9d 54 57    ...
    sta l5b54,x                                                       ; 7e2b: 9d 54 5b    ...
    sta l5f54,x                                                       ; 7e2e: 9d 54 5f    ...
    dex                                                               ; 7e31: ca          J
    bmi return_18                                                     ; 7e32: 30 03       ..
    jmp c7c21                                                         ; 7e34: 4c 21 7c    ...

; $7e37 referenced 1 time by $7e32
return_18
    rts                                                               ; 7e37: 60          .

; $7e38 referenced 16 times by $62ac, $6521, $6686, $6731, $687f, $6887, $6b50, $6c09, $6c0f, $6d93, $6df0, $6e39, $716d, $7204, $724a, $8647
drawClearScreen
    lda #0                                                            ; 7e38: a9 00       ).
    tax                                                               ; 7e3a: aa          *   ; X=0
; $7e3b referenced 1 time by $7efe
c7e3b
    sta l2000,x                                                       ; 7e3b: 9d 00 20    ... ; A=0
    sta logo_picture,x                                                ; 7e3e: 9d 00 40    ...
    sta l2100,x                                                       ; 7e41: 9d 00 21    ...
    sta l4100,x                                                       ; 7e44: 9d 00 41    ...
    sta l2200,x                                                       ; 7e47: 9d 00 22    ...
    sta l4200,x                                                       ; 7e4a: 9d 00 42    ...
    sta l2300,x                                                       ; 7e4d: 9d 00 23    ...
    sta l4300,x                                                       ; 7e50: 9d 00 43    ...
    sta l2400,x                                                       ; 7e53: 9d 00 24    ...
    sta l4400,x                                                       ; 7e56: 9d 00 44    ...
    sta l2500,x                                                       ; 7e59: 9d 00 25    ...
    sta l4500,x                                                       ; 7e5c: 9d 00 45    ...
    sta l2600,x                                                       ; 7e5f: 9d 00 26    ...
    sta l4600,x                                                       ; 7e62: 9d 00 46    ...
    sta l2700,x                                                       ; 7e65: 9d 00 27    ...
    sta l4700,x                                                       ; 7e68: 9d 00 47    ...
    sta l2800,x                                                       ; 7e6b: 9d 00 28    ...
    sta l4800,x                                                       ; 7e6e: 9d 00 48    ...
    sta l2900,x                                                       ; 7e71: 9d 00 29    ...
    sta l4900,x                                                       ; 7e74: 9d 00 49    ...
    sta l2a00,x                                                       ; 7e77: 9d 00 2a    ...
    sta l4a00,x                                                       ; 7e7a: 9d 00 4a    ...
    sta l2b00,x                                                       ; 7e7d: 9d 00 2b    ...
    sta l4b00,x                                                       ; 7e80: 9d 00 4b    ...
    sta l2c00,x                                                       ; 7e83: 9d 00 2c    ...
    sta l4c00,x                                                       ; 7e86: 9d 00 4c    ...
    sta l2d00,x                                                       ; 7e89: 9d 00 2d    ...
    sta l4d00,x                                                       ; 7e8c: 9d 00 4d    ...
    sta l2e00,x                                                       ; 7e8f: 9d 00 2e    ...
    sta l4e00,x                                                       ; 7e92: 9d 00 4e    ...
    sta l2f00,x                                                       ; 7e95: 9d 00 2f    ...
    sta l4f00,x                                                       ; 7e98: 9d 00 4f    ...
    sta l3000,x                                                       ; 7e9b: 9d 00 30    ...
    sta l5000,x                                                       ; 7e9e: 9d 00 50    ...
    sta l3100,x                                                       ; 7ea1: 9d 00 31    ...
    sta l5100,x                                                       ; 7ea4: 9d 00 51    ...
    sta l3200,x                                                       ; 7ea7: 9d 00 32    ...
    sta l5200,x                                                       ; 7eaa: 9d 00 52    ...
    sta l3300,x                                                       ; 7ead: 9d 00 33    ...
    sta l5300,x                                                       ; 7eb0: 9d 00 53    ...
    sta l3400,x                                                       ; 7eb3: 9d 00 34    ...
    sta l5400,x                                                       ; 7eb6: 9d 00 54    ...
    sta l3500,x                                                       ; 7eb9: 9d 00 35    ...
    sta l5500,x                                                       ; 7ebc: 9d 00 55    ...
    sta l3600,x                                                       ; 7ebf: 9d 00 36    ...
    sta l5600,x                                                       ; 7ec2: 9d 00 56    ...
    sta l3700,x                                                       ; 7ec5: 9d 00 37    ...
    sta l5700,x                                                       ; 7ec8: 9d 00 57    ...
    sta l3800,x                                                       ; 7ecb: 9d 00 38    ...
    sta l5800,x                                                       ; 7ece: 9d 00 58    ...
    sta l3900,x                                                       ; 7ed1: 9d 00 39    ...
    sta l5900,x                                                       ; 7ed4: 9d 00 59    ...
    sta l3a00,x                                                       ; 7ed7: 9d 00 3a    ...
    sta l5a00,x                                                       ; 7eda: 9d 00 5a    ...
    sta l3b00,x                                                       ; 7edd: 9d 00 3b    ...
    sta l5b00,x                                                       ; 7ee0: 9d 00 5b    ...
    sta l3c00,x                                                       ; 7ee3: 9d 00 3c    ...
    sta l5c00,x                                                       ; 7ee6: 9d 00 5c    ...
    sta l3d00,x                                                       ; 7ee9: 9d 00 3d    ...
    sta l5d00,x                                                       ; 7eec: 9d 00 5d    ...
    sta l3e00,x                                                       ; 7eef: 9d 00 3e    ...
    sta l5e00,x                                                       ; 7ef2: 9d 00 5e    ...
    sta l3f00,x                                                       ; 7ef5: 9d 00 3f    ...
    sta l5f00,x                                                       ; 7ef8: 9d 00 5f    ...
    dex                                                               ; 7efb: ca          J
    beq return_19                                                     ; 7efc: f0 03       p.
    jmp c7e3b                                                         ; 7efe: 4c 3b 7e    ...

; $7f01 referenced 1 time by $7efc
return_19
    rts                                                               ; 7f01: 60          .

; $7f02 referenced 2 times by $6936, $768f
drawInvertVisibleScreen
    ; On Entry:
    ;     backLayer is an input
    lda #0                                                            ; 7f02: a9 00       ).
    sta tempBlock+7                                                   ; 7f04: 85 5d       ..
    lda backLayer                                                     ; 7f06: a5 8f       %.
    eor #1                                                            ; 7f08: 49 01       ..
    tax                                                               ; 7f0a: aa          *
    lda lad95,x                                                       ; 7f0b: bd 95 ad    =.-
    sta tempBlock+8                                                   ; 7f0e: 85 5e       ..
    ; Exclusive-OR 8192 bytes at (tempBlock+7) with $7f
    ldy #0                                                            ; 7f10: a0 00        .
    ldx #$20                                                          ; 7f12: a2 20       ".
; $7f14 referenced 2 times by $7f1b, $7f20
c7f14
    lda (tempBlock+7),y                                               ; 7f14: b1 5d       1.
    eor #$7f                                                          ; 7f16: 49 7f       ..
    sta (tempBlock+7),y                                               ; 7f18: 91 5d       ..
    dey                                                               ; 7f1a: 88          .
    bne c7f14                                                         ; 7f1b: d0 f7       Pw
    inc tempBlock+8                                                   ; 7f1d: e6 5e       f.
    dex                                                               ; 7f1f: ca          J
    bne c7f14                                                         ; 7f20: d0 f2       Pr
    rts                                                               ; 7f22: 60          .

; $7f23 referenced 3 times by $649e, $64a8, $84ca
drawPlotXY
    ; On Entry:
    ;     X and Y are inputs
    ;     tempBlock+14, tempBlock+15 and zVramH are inputs
    txa                                                               ; 7f23: 8a          .
    lsr                                                               ; 7f24: 4a          .
    sta tempBlock+18                                                  ; 7f25: 85 68       ..
    lda #0                                                            ; 7f27: a9 00       ).
    rol                                                               ; 7f29: 2a          .
    sta tempBlock+16                                                  ; 7f2a: 85 66       ..
    tya                                                               ; 7f2c: 98          .
    asl                                                               ; 7f2d: 0a          .
    asl                                                               ; 7f2e: 0a          .
    tay                                                               ; 7f2f: a8          (
    lda tempBlock+15                                                  ; 7f30: a5 65       %.
    asl                                                               ; 7f32: 0a          .
    asl                                                               ; 7f33: 0a          .
    sta tempBlock+17                                                  ; 7f34: 85 67       ..
; $7f36 referenced 1 time by $7f74
c7f36
    clc                                                               ; 7f36: 18          .
    lda lab63,y                                                       ; 7f37: b9 63 ab    9.+
    adc tempBlock+18                                                  ; 7f3a: 65 68       ..
    sta l7f66                                                         ; 7f3c: 8d 66 7f    ...
    sta l7f69                                                         ; 7f3f: 8d 69 7f    ...
    lda lac23,y                                                       ; 7f42: b9 23 ac    9.,
    adc zVramH                                                        ; 7f45: 65 52       ..
    sta l7f67                                                         ; 7f47: 8d 67 7f    ...
    sta l7f6a                                                         ; 7f4a: 8d 6a 7f    ...
    ldx tempBlock+14                                                  ; 7f4d: a6 64       &.
    dex                                                               ; 7f4f: ca          J
    stx tempBlock+19                                                  ; 7f50: 86 69       ..
; $7f52 referenced 1 time by $7f6f
loop_c7f52
    txa                                                               ; 7f52: 8a          .
    clc                                                               ; 7f53: 18          .
    adc tempBlock+16                                                  ; 7f54: 65 66       ..
    and #1                                                            ; 7f56: 29 01       ..
    tax                                                               ; 7f58: aa          *
    lda lace3,x                                                       ; 7f59: bd e3 ac    =c,
    pha                                                               ; 7f5c: 48          .
    lda tempBlock+19                                                  ; 7f5d: a5 69       %.
    clc                                                               ; 7f5f: 18          .
    adc tempBlock+16                                                  ; 7f60: 65 66       ..
    lsr                                                               ; 7f62: 4a          .
    tax                                                               ; 7f63: aa          *
    pla                                                               ; 7f64: 68          .
c7f65
l7f66 equ c7f65+1
l7f67 equ c7f65+2
    ora lffff,x                                                       ; 7f65: 1d ff ff    ...
; $7f66 referenced 1 time by $7f3c
; $7f67 referenced 1 time by $7f47
c7f68
l7f69 equ c7f68+1
l7f6a equ c7f68+2
    sta lffff,x                                                       ; 7f68: 9d ff ff    ...
; $7f69 referenced 1 time by $7f3f
; $7f6a referenced 1 time by $7f4a
    dec tempBlock+19                                                  ; 7f6b: c6 69       F.
    ldx tempBlock+19                                                  ; 7f6d: a6 69       &.
    bpl loop_c7f52                                                    ; 7f6f: 10 e1       .a
    iny                                                               ; 7f71: c8          H
    dec tempBlock+17                                                  ; 7f72: c6 67       F.
    bne c7f36                                                         ; 7f74: d0 c0       P@
    rts                                                               ; 7f76: 60          .

; $7f77 referenced 8 times by $800d, $806a, $80d6, $8133, $818b, $81dc, $823c, $83c9
drawSprite
    ; On Entry:
    ;     tempBlock+2, tempBlock+3, tempBlock+5, tempBlock+8, zCollision, zScreenCol
    ;     and zVramH are inputs
    lda zScreenCol                                                    ; 7f77: a5 53       %.
    lsr                                                               ; 7f79: 4a          .
    sta tempBlock+4                                                   ; 7f7a: 85 5a       ..
    ldy tempBlock+2                                                   ; 7f7c: a4 58       $.
    cpy #8                                                            ; 7f7e: c0 08       @.
    bcc return_20                                                     ; 7f80: 90 49       ..
; $7f82 referenced 2 times by $7fc4, $7fc9
c7f82
    clc                                                               ; 7f82: 18          .
    ldx tempBlock+3                                                   ; 7f83: a6 59       &.
    lda lab63,y                                                       ; 7f85: b9 63 ab    9.+
    adc tempBlock+4                                                   ; 7f88: 65 5a       ..
    sta l7fa1                                                         ; 7f8a: 8d a1 7f    .!.
    sta l7fa4                                                         ; 7f8d: 8d a4 7f    .$.
    lda lac23,y                                                       ; 7f90: b9 23 ac    9.,
    adc zVramH                                                        ; 7f93: 65 52       ..
    sta l7fa2                                                         ; 7f95: 8d a2 7f    .".
    sta l7fa5                                                         ; 7f98: 8d a5 7f    .%.
; $7f9b referenced 1 time by $7fb0
loop_c7f9b
l7f9c equ loop_c7f9b+1
l7f9d equ loop_c7f9b+2
    lda lffff,x                                                       ; 7f9b: bd ff ff    =..
; $7f9c referenced 17 times by $7fbe, $7fc1, $7ff1, $8005, $8061, $809c, $80b0, $810b, $811d, $8163, $817e, $81b8, $81ce, $820b, $822e, $839e, $83b2
; $7f9d referenced 16 times by $7fc6, $7ff6, $800a, $8067, $80a2, $80b6, $8111, $8123, $8169, $8184, $81bd, $81d4, $8211, $8234, $83a4, $83b8
    sta tempBlock+6                                                   ; 7f9e: 85 5c       ..
c7fa0
l7fa1 equ c7fa0+1
l7fa2 equ c7fa0+2
    eor lffff,x                                                       ; 7fa0: 5d ff ff    ...
; $7fa1 referenced 1 time by $7f8a
; $7fa2 referenced 1 time by $7f95
c7fa3
l7fa4 equ c7fa3+1
l7fa5 equ c7fa3+2
    sta lffff,x                                                       ; 7fa3: 9d ff ff    ...
; $7fa4 referenced 1 time by $7f8d
; $7fa5 referenced 1 time by $7f98
    and tempBlock+6                                                   ; 7fa6: 25 5c       ..
    cmp tempBlock+6                                                   ; 7fa8: c5 5c       E.
    clc                                                               ; 7faa: 18          .
    beq c7faf                                                         ; 7fab: f0 02       p.
    inc zCollision                                                    ; 7fad: e6 55       f.
; $7faf referenced 1 time by $7fab
c7faf
    dex                                                               ; 7faf: ca          J
    bpl loop_c7f9b                                                    ; 7fb0: 10 e9       .i
    dec tempBlock+5                                                   ; 7fb2: c6 5b       F.
    beq return_20                                                     ; 7fb4: f0 15       p.
    dey                                                               ; 7fb6: 88          .
    cpy #8                                                            ; 7fb7: c0 08       @.
    bcc return_20                                                     ; 7fb9: 90 10       ..
    clc                                                               ; 7fbb: 18          .
    lda tempBlock+8                                                   ; 7fbc: a5 5e       %.
    adc l7f9c                                                         ; 7fbe: 6d 9c 7f    ...
    sta l7f9c                                                         ; 7fc1: 8d 9c 7f    ...
    bcc c7f82                                                         ; 7fc4: 90 bc       .<
    inc l7f9d                                                         ; 7fc6: ee 9d 7f    n..
    bne c7f82                                                         ; 7fc9: d0 b7       P7
; $7fcb referenced 3 times by $7f80, $7fb4, $7fb9
return_20
    rts                                                               ; 7fcb: 60          .

; $7fcc referenced 2 times by $70fa, $713c
drawPlayer
    ; On Entry:
    ;     audioFrame, bufferDraw, playerDead, playerShipX, playerShipY, tempBlock+9,
    ;     zCollision and zVramH are inputs
    lda playerShipY                                                   ; 7fcc: a5 7d       %.
    sta tempBlock+2                                                   ; 7fce: 85 58       ..
    lda #$0c                                                          ; 7fd0: a9 0c       ).
    sta tempBlock+5                                                   ; 7fd2: 85 5b       ..
    lda playerShipX                                                   ; 7fd4: a5 7c       %.
    sta zScreenCol                                                    ; 7fd6: 85 53       ..
    clc                                                               ; 7fd8: 18          .
    adc bufferDraw                                                    ; 7fd9: 65 87       ..
    sta zEnemyCol                                                     ; 7fdb: 85 54       ..
    lda playerDead                                                    ; 7fdd: a5 80       %.
    bne c8040                                                         ; 7fdf: d0 5f       P.
    lda zScreenCol                                                    ; 7fe1: a5 53       %.
    and #1                                                            ; 7fe3: 29 01       ..
    beq c7ffb                                                         ; 7fe5: f0 14       p.
    lda #3                                                            ; 7fe7: a9 03       ).
    sta tempBlock+3                                                   ; 7fe9: 85 59       ..
    lda #4                                                            ; 7feb: a9 04       ).
    sta tempBlock+8                                                   ; 7fed: 85 5e       ..
    lda #$55                                                          ; 7fef: a9 55       ).
    sta l7f9c                                                         ; 7ff1: 8d 9c 7f    ...
    lda #$b2 ; '2'                                                    ; 7ff4: a9 b2       )2
    sta l7f9d                                                         ; 7ff6: 8d 9d 7f    ...
    bne c800d                                                         ; 7ff9: d0 12       P.  ; ALWAYS branch

; $7ffb referenced 1 time by $7fe5
c7ffb
    lda #2                                                            ; 7ffb: a9 02       ).
    sta tempBlock+3                                                   ; 7ffd: 85 59       ..
    lda #3                                                            ; 7fff: a9 03       ).
    sta tempBlock+8                                                   ; 8001: 85 5e       ..
    lda #$31                                                          ; 8003: a9 31       ).
    sta l7f9c                                                         ; 8005: 8d 9c 7f    ...
    lda #$b2 ; '2'                                                    ; 8008: a9 b2       )2
    sta l7f9d                                                         ; 800a: 8d 9d 7f    ...
; $800d referenced 1 time by $7ff9
c800d
    jsr drawSprite                                                    ; 800d: 20 77 7f    ...
    lda zCollision                                                    ; 8010: a5 55       %.
    beq return_21                                                     ; 8012: f0 2b       p.
    ldx zEnemyCol                                                     ; 8014: a6 54       &.
    ldy #4                                                            ; 8016: a0 04        .
; $8018 referenced 1 time by $803a
c8018
    lda playerShipY                                                   ; 8018: a5 7d       %.
    sec                                                               ; 801a: 38          .
    sbc #$0c                                                          ; 801b: e9 0c       i.
    cmp lb622,x                                                       ; 801d: dd 22 b6    ].6
    bcs c8036                                                         ; 8020: b0 14       0.
    sec                                                               ; 8022: 38          .
    lda lb622,x                                                       ; 8023: bd 22 b6    =.6
    sbc #$10                                                          ; 8026: e9 10       i.
    cmp playerShipY                                                   ; 8028: c5 7d       E.
    bcs c8036                                                         ; 802a: b0 0a       0.
    lda #1                                                            ; 802c: a9 01       ).
    sta tempBlock+3                                                   ; 802e: 85 59       ..
    jsr gameKillEnemy                                                 ; 8030: 20 bc 76    .<.
    jmp gamePlayerCollision                                           ; 8033: 4c e3 75    .c.

; $8036 referenced 2 times by $8020, $802a
c8036
    inc zEnemyCol                                                     ; 8036: e6 54       f.
    inx                                                               ; 8038: e8          h
    dey                                                               ; 8039: 88          .
    bne c8018                                                         ; 803a: d0 dc       P\
    jmp gamePlayerCollision                                           ; 803c: 4c e3 75    .c.

; $803f referenced 1 time by $8012
return_21
    rts                                                               ; 803f: 60          .

; $8040 referenced 1 time by $7fdf
c8040
    inc tempBlock+9                                                   ; 8040: e6 5f       f.
    lda tempBlock+9                                                   ; 8042: a5 5f       %.
    lsr                                                               ; 8044: 4a          .
    tax                                                               ; 8045: aa          *
    cpx #4                                                            ; 8046: e0 04       `.
    bcc c804e                                                         ; 8048: 90 04       ..
    ldx #0                                                            ; 804a: a2 00       ".
    stx tempBlock+9                                                   ; 804c: 86 5f       ..
; $804e referenced 1 time by $8048
c804e
    stx audioExplFrame                                                ; 804e: 86 98       ..
    lda audioFrame                                                    ; 8050: a5 97       %.
    ora #$10                                                          ; 8052: 09 10       ..
    sta audioFrame                                                    ; 8054: 85 97       ..
    lda #3                                                            ; 8056: a9 03       ).
    sta tempBlock+8                                                   ; 8058: 85 5e       ..
    lda #3                                                            ; 805a: a9 03       ).
    sta tempBlock+3                                                   ; 805c: 85 59       ..
    ; Set l7f9c to the address at lad83+X (low byte) and lad87+X (high byte)
    lda lad83,x                                                       ; 805e: bd 83 ad    =.-
    sta l7f9c                                                         ; 8061: 8d 9c 7f    ...
    lda lad87,x                                                       ; 8064: bd 87 ad    =.-
    sta l7f9d                                                         ; 8067: 8d 9d 7f    ...
    jmp drawSprite                                                    ; 806a: 4c 77 7f    ...

; $806d referenced 1 time by $83f9
drawRadar
    ; On Entry:
    ;     A and X are inputs
    ;     zCollision, zScreenCol and zVramH are inputs
    and #$7c                                                          ; 806d: 29 7c       ..
    lsr                                                               ; 806f: 4a          .
    lsr                                                               ; 8070: 4a          .
    sta tempBlock+6                                                   ; 8071: 85 5c       ..
    lda lb622,x                                                       ; 8073: bd 22 b6    =.6
    sta tempBlock+2                                                   ; 8076: 85 58       ..
    lda #$10                                                          ; 8078: a9 10       ).
    sta tempBlock+5                                                   ; 807a: 85 5b       ..
    lda zScreenCol                                                    ; 807c: a5 53       %.
    and #1                                                            ; 807e: 29 01       ..
    beq c80ab                                                         ; 8080: f0 29       p.
    lda #3                                                            ; 8082: a9 03       ).
    sta tempBlock+8                                                   ; 8084: 85 5e       ..
    lda #$3f                                                          ; 8086: a9 3f       ).
    sec                                                               ; 8088: 38          .
    sbc zScreenCol                                                    ; 8089: e5 53       e.
    lsr                                                               ; 808b: 4a          .
    cmp #3                                                            ; 808c: c9 03       I.
    bcc c8092                                                         ; 808e: 90 02       ..
    lda #2                                                            ; 8090: a9 02       ).
; $8092 referenced 1 time by $808e
c8092
    sta tempBlock+3                                                   ; 8092: 85 59       ..
    lda tempBlock+6                                                   ; 8094: a5 5c       %.
    lsr                                                               ; 8096: 4a          .
    lsr                                                               ; 8097: 4a          .
    tax                                                               ; 8098: aa          *
    ; Set l7f9c to the address at lad39+X (low byte) and lad41+X (high byte)
    lda lad39,x                                                       ; 8099: bd 39 ad    =.-
    sta l7f9c                                                         ; 809c: 8d 9c 7f    ...
    lda lad41,x                                                       ; 809f: bd 41 ad    =.-
    sta l7f9d                                                         ; 80a2: 8d 9d 7f    ...
    lda #4                                                            ; 80a5: a9 04       ).
    sta tempBlock+7                                                   ; 80a7: 85 5d       ..
    bne c80d6                                                         ; 80a9: d0 2b       P.  ; ALWAYS branch

; $80ab referenced 1 time by $8080
c80ab
    ldx tempBlock+6                                                   ; 80ab: a6 5c       &.
    ; Set l7f9c to the address at lacf9+X (low byte) and lad19+X (high byte)
    lda lacf9,x                                                       ; 80ad: bd f9 ac    =y,
    sta l7f9c                                                         ; 80b0: 8d 9c 7f    ...
    lda lad19,x                                                       ; 80b3: bd 19 ad    =.-
    sta l7f9d                                                         ; 80b6: 8d 9d 7f    ...
    txa                                                               ; 80b9: 8a          .
    and #3                                                            ; 80ba: 29 03       ..
    tax                                                               ; 80bc: aa          *
    ; Set tempBlock+7 to the address at lad49+X (low byte) and lad4d+X (high byte)
    lda lad49,x                                                       ; 80bd: bd 49 ad    =.-
    sta tempBlock+7                                                   ; 80c0: 85 5d       ..
    lda lad4d,x                                                       ; 80c2: bd 4d ad    =.-
    sta tempBlock+8                                                   ; 80c5: 85 5e       ..
    lda lad51,x                                                       ; 80c7: bd 51 ad    =.-
    sta tempBlock+3                                                   ; 80ca: 85 59       ..
    lda zScreenCol                                                    ; 80cc: a5 53       %.
    cmp #$3e                                                          ; 80ce: c9 3e       I.
    bcc c80d6                                                         ; 80d0: 90 04       ..
    lda #0                                                            ; 80d2: a9 00       ).
    sta tempBlock+3                                                   ; 80d4: 85 59       ..
; $80d6 referenced 2 times by $80a9, $80d0
c80d6
    jmp drawSprite                                                    ; 80d6: 4c 77 7f    ...

; $80d9 referenced 1 time by $8407
drawMissile
    ; On Entry:
    ;     A and X are inputs
    ;     Bit76Mask, zCollision, zScreenCol and zVramH are inputs
    tay                                                               ; 80d9: a8          (
    lda lb622,x                                                       ; 80da: bd 22 b6    =.6
    sta tempBlock+2                                                   ; 80dd: 85 58       ..
    tya                                                               ; 80df: 98          .
    and #$c4 ; 'D'                                                    ; 80e0: 29 c4       .D
    lsr                                                               ; 80e2: 4a          .
    bit Bit76Mask                                                     ; 80e3: 24 76       ..
    beq c80e9                                                         ; 80e5: f0 02       p.
    ora #1                                                            ; 80e7: 09 01       ..
; $80e9 referenced 1 time by $80e5
c80e9
    and #3                                                            ; 80e9: 29 03       ..
    tax                                                               ; 80eb: aa          *
    lda #$0e                                                          ; 80ec: a9 0e       ).
    sta tempBlock+5                                                   ; 80ee: 85 5b       ..
    lda zScreenCol                                                    ; 80f0: a5 53       %.
    and #1                                                            ; 80f2: 29 01       ..
    beq c811a                                                         ; 80f4: f0 24       p.
    lda #2                                                            ; 80f6: a9 02       ).
    sta tempBlock+8                                                   ; 80f8: 85 5e       ..
    lda zScreenCol                                                    ; 80fa: a5 53       %.
    cmp #$3f                                                          ; 80fc: c9 3f       I.
    bne c8104                                                         ; 80fe: d0 04       P.
    lda #0                                                            ; 8100: a9 00       ).
    beq c8106                                                         ; 8102: f0 02       p.  ; ALWAYS branch

; $8104 referenced 1 time by $80fe
c8104
    lda #1                                                            ; 8104: a9 01       ).
; $8106 referenced 1 time by $8102
c8106
    sta tempBlock+3                                                   ; 8106: 85 59       ..
    ; Set l7f9c to the address at lad5d+X (low byte) and lad5f+X (high byte)
    lda lad5d,x                                                       ; 8108: bd 5d ad    =.-
    sta l7f9c                                                         ; 810b: 8d 9c 7f    ...
    lda lad5f,x                                                       ; 810e: bd 5f ad    =.-
    sta l7f9d                                                         ; 8111: 8d 9d 7f    ...
    lda #2                                                            ; 8114: a9 02       ).
    sta tempBlock+7                                                   ; 8116: 85 5d       ..
    bne c8133                                                         ; 8118: d0 19       P.  ; ALWAYS branch

; $811a referenced 1 time by $80f4
c811a
    ; Set l7f9c to the address at lad55+X (low byte) and lad59+X (high byte)
    lda lad55,x                                                       ; 811a: bd 55 ad    =.-
    sta l7f9c                                                         ; 811d: 8d 9c 7f    ...
    lda lad59,x                                                       ; 8120: bd 59 ad    =.-
    sta l7f9d                                                         ; 8123: 8d 9d 7f    ...
    lda #1                                                            ; 8126: a9 01       ).
    sta tempBlock+7                                                   ; 8128: 85 5d       ..
    lda lad61,x                                                       ; 812a: bd 61 ad    =.-
    sta tempBlock+8                                                   ; 812d: 85 5e       ..
    lda #0                                                            ; 812f: a9 00       ).
    sta tempBlock+3                                                   ; 8131: 85 59       ..
; $8133 referenced 1 time by $8118
c8133
    jmp drawSprite                                                    ; 8133: 4c 77 7f    ...

; $8136 referenced 1 time by $8402
drawNuke
    ; On Entry:
    ;     A and X are inputs
    ;     Bit3Mask, zCollision, zScreenCol and zVramH are inputs
    tay                                                               ; 8136: a8          (
    lda lb622,x                                                       ; 8137: bd 22 b6    =.6
    sta tempBlock+2                                                   ; 813a: 85 58       ..
    tya                                                               ; 813c: 98          .
    ldx #0                                                            ; 813d: a2 00       ".
    bit Bit3Mask                                                      ; 813f: 24 6e       ..
    beq c8144                                                         ; 8141: f0 01       p.
    inx                                                               ; 8143: e8          h   ; X=1
; $8144 referenced 1 time by $8141
c8144
    lda #8                                                            ; 8144: a9 08       ).
    sta tempBlock+5                                                   ; 8146: 85 5b       ..
    lda zScreenCol                                                    ; 8148: a5 53       %.
    and #1                                                            ; 814a: 29 01       ..
    beq c8172                                                         ; 814c: f0 24       p.
    lda #2                                                            ; 814e: a9 02       ).
    sta tempBlock+8                                                   ; 8150: 85 5e       ..
    lda zScreenCol                                                    ; 8152: a5 53       %.
    cmp #$3f                                                          ; 8154: c9 3f       I.
    bne c815c                                                         ; 8156: d0 04       P.
    lda #0                                                            ; 8158: a9 00       ).
    beq c815e                                                         ; 815a: f0 02       p.  ; ALWAYS branch

; $815c referenced 1 time by $8156
c815c
    lda #1                                                            ; 815c: a9 01       ).
; $815e referenced 1 time by $815a
c815e
    sta tempBlock+3                                                   ; 815e: 85 59       ..
    ; Set l7f9c to the address at lad7f+X
    lda lad7f,x                                                       ; 8160: bd 7f ad    =.-
    sta l7f9c                                                         ; 8163: 8d 9c 7f    ...
    lda lad80,x                                                       ; 8166: bd 80 ad    =.-
    sta l7f9d                                                         ; 8169: 8d 9d 7f    ...
    lda #2                                                            ; 816c: a9 02       ).
    sta tempBlock+7                                                   ; 816e: 85 5d       ..
    bne c818b                                                         ; 8170: d0 19       P.  ; ALWAYS branch

; $8172 referenced 1 time by $814c
c8172
    lda lad81,x                                                       ; 8172: bd 81 ad    =.-
    sta tempBlock+8                                                   ; 8175: 85 5e       ..
    lda #0                                                            ; 8177: a9 00       ).
    sta tempBlock+3                                                   ; 8179: 85 59       ..
    ; Set l7f9c to the address at lad7b+X (low byte) and lad7d+X (high byte)
    lda lad7b,x                                                       ; 817b: bd 7b ad    =.-
    sta l7f9c                                                         ; 817e: 8d 9c 7f    ...
    lda lad7d,x                                                       ; 8181: bd 7d ad    =.-
    sta l7f9d                                                         ; 8184: 8d 9d 7f    ...
    lda #1                                                            ; 8187: a9 01       ).
    sta tempBlock+7                                                   ; 8189: 85 5d       ..
; $818b referenced 1 time by $8170
c818b
    jmp drawSprite                                                    ; 818b: 4c 77 7f    ...

; $818e referenced 1 time by $83f4
drawMonster
    ; On Entry:
    ;     A: 1 to $ff
    ;     X is an input
    ;     zCollision, zScreenCol and zVramH are inputs
    tay                                                               ; 818e: a8          (
    lda lb622,x                                                       ; 818f: bd 22 b6    =.6
    sta tempBlock+2                                                   ; 8192: 85 58       ..
    lda #2                                                            ; 8194: a9 02       ).
    sta tempBlock+8                                                   ; 8196: 85 5e       ..
    tya                                                               ; 8198: 98          .
    lsr                                                               ; 8199: 4a          .
    lsr                                                               ; 819a: 4a          .
    and #3                                                            ; 819b: 29 03       ..
    tax                                                               ; 819d: aa          *
    lda #$0d                                                          ; 819e: a9 0d       ).
    sta tempBlock+5                                                   ; 81a0: 85 5b       ..
    lda zScreenCol                                                    ; 81a2: a5 53       %.
    and #1                                                            ; 81a4: 29 01       ..
    beq c81c6                                                         ; 81a6: f0 1e       p.
    lda zScreenCol                                                    ; 81a8: a5 53       %.
    cmp #$3f                                                          ; 81aa: c9 3f       I.
    bne c81b2                                                         ; 81ac: d0 04       P.
    lda #0                                                            ; 81ae: a9 00       ).
    beq c81b4                                                         ; 81b0: f0 02       p.  ; ALWAYS branch

; $81b2 referenced 1 time by $81ac
c81b2
    lda #1                                                            ; 81b2: a9 01       ).
; $81b4 referenced 1 time by $81b0
c81b4
    sta tempBlock+3                                                   ; 81b4: 85 59       ..
    lda #$de ; '^'                                                    ; 81b6: a9 de       )^
    sta l7f9c                                                         ; 81b8: 8d 9c 7f    ...
    lda #$b1 ; '1'                                                    ; 81bb: a9 b1       )1
    sta l7f9d                                                         ; 81bd: 8d 9d 7f    ...
    lda #3                                                            ; 81c0: a9 03       ).
    sta tempBlock+7                                                   ; 81c2: 85 5d       ..
    bne c81dc                                                         ; 81c4: d0 16       P.  ; ALWAYS branch

; $81c6 referenced 1 time by $81a6
c81c6
    lda lad78,x                                                       ; 81c6: bd 78 ad    =.-
    sta tempBlock+3                                                   ; 81c9: 85 59       ..
    ; Set l7f9c to the address at lad6f+X (low byte) and lad72+X (high byte)
    lda lad6f,x                                                       ; 81cb: bd 6f ad    =.-
    sta l7f9c                                                         ; 81ce: 8d 9c 7f    ...
    lda lad72,x                                                       ; 81d1: bd 72 ad    =.-
    sta l7f9d                                                         ; 81d4: 8d 9d 7f    ...
    lda lad75,x                                                       ; 81d7: bd 75 ad    =.-
    sta tempBlock+7                                                   ; 81da: 85 5d       ..
; $81dc referenced 1 time by $81c4
c81dc
    jmp drawSprite                                                    ; 81dc: 4c 77 7f    ...

; $81df referenced 1 time by $7142
drawBombs
    ; On Entry:
    ;     zCollision and zVramH are inputs
    ldx #1                                                            ; 81df: a2 01       ".
    ; Search 2 bytes from lb31e for a non-zero byte
; $81e1 referenced 1 time by $81e7
loop_c81e1
    lda lb31e,x                                                       ; 81e1: bd 1e b3    =.3
    bne c81eb                                                         ; 81e4: d0 05       P.
; $81e6 referenced 1 time by $8282
c81e6
    dex                                                               ; 81e6: ca          J
    bpl loop_c81e1                                                    ; 81e7: 10 f8       .x
    clc                                                               ; 81e9: 18          .
    rts                                                               ; 81ea: 60          .

; $81eb referenced 1 time by $81e4
c81eb
    stx tempBlock+1                                                   ; 81eb: 86 57       ..
    sta tempBlock+2                                                   ; 81ed: 85 58       ..
    lda lb31c,x                                                       ; 81ef: bd 1c b3    =.3
    sta zScreenCol                                                    ; 81f2: 85 53       ..
    and #1                                                            ; 81f4: 29 01       ..
    beq c821b                                                         ; 81f6: f0 23       p.
    lda #1                                                            ; 81f8: a9 01       ).
    sta tempBlock+3                                                   ; 81fa: 85 59       ..
    lda #2                                                            ; 81fc: a9 02       ).
    sta tempBlock+8                                                   ; 81fe: 85 5e       ..
    lda lb320,x                                                       ; 8200: bd 20 b3    =.3
    tax                                                               ; 8203: aa          *
    beq c8208                                                         ; 8204: f0 02       p.
    ldx #1                                                            ; 8206: a2 01       ".
; $8208 referenced 1 time by $8204
c8208
    ; Set l7f9c to the address at lad69+X (low byte) and lad6b+X (high byte)
    lda lad69,x                                                       ; 8208: bd 69 ad    =.-
    sta l7f9c                                                         ; 820b: 8d 9c 7f    ...
    lda lad6b,x                                                       ; 820e: bd 6b ad    =.-
    sta l7f9d                                                         ; 8211: 8d 9d 7f    ...
    lda lad6d,x                                                       ; 8214: bd 6d ad    =.-
    sta tempBlock+5                                                   ; 8217: 85 5b       ..
    bne c823c                                                         ; 8219: d0 21       P.
; $821b referenced 1 time by $81f6
c821b
    lda #0                                                            ; 821b: a9 00       ).
    sta tempBlock+3                                                   ; 821d: 85 59       ..
    lda #1                                                            ; 821f: a9 01       ).
    sta tempBlock+8                                                   ; 8221: 85 5e       ..
    lda lb320,x                                                       ; 8223: bd 20 b3    =.3
    tax                                                               ; 8226: aa          *
    beq c822b                                                         ; 8227: f0 02       p.
    ldx #1                                                            ; 8229: a2 01       ".
; $822b referenced 1 time by $8227
c822b
    ; Set l7f9c to the address at lad65+X (low byte) and lad67+X (high byte)
    lda lad65,x                                                       ; 822b: bd 65 ad    =.-
    sta l7f9c                                                         ; 822e: 8d 9c 7f    ...
    lda lad67,x                                                       ; 8231: bd 67 ad    =.-
    sta l7f9d                                                         ; 8234: 8d 9d 7f    ...
    lda lad6d,x                                                       ; 8237: bd 6d ad    =.-
    sta tempBlock+5                                                   ; 823a: 85 5b       ..
; $823c referenced 1 time by $8219
c823c
    jsr drawSprite                                                    ; 823c: 20 77 7f    ...
    lda zCollision                                                    ; 823f: a5 55       %.
    beq c8280                                                         ; 8241: f0 3d       p.
    lda zScreenCol                                                    ; 8243: a5 53       %.
    clc                                                               ; 8245: 18          .
    adc bufferDraw                                                    ; 8246: 65 87       ..
    tax                                                               ; 8248: aa          *
    ldy #2                                                            ; 8249: a0 02        .
; $824b referenced 1 time by $8267
loop_c824b
    stx zEnemyCol                                                     ; 824b: 86 54       ..
    lda lb622,x                                                       ; 824d: bd 22 b6    =.6
    beq c8263                                                         ; 8250: f0 11       p.
    sec                                                               ; 8252: 38          .
    sbc #$10                                                          ; 8253: e9 10       i.
    cmp tempBlock+2                                                   ; 8255: c5 58       E.
    bcs c8263                                                         ; 8257: b0 0a       0.
    lda tempBlock+2                                                   ; 8259: a5 58       %.
    sec                                                               ; 825b: 38          .
    sbc #6                                                            ; 825c: e9 06       i.
    cmp lb622,x                                                       ; 825e: dd 22 b6    ].6
    bcc c8269                                                         ; 8261: 90 06       ..
; $8263 referenced 2 times by $8250, $8257
c8263
    inx                                                               ; 8263: e8          h
    dey                                                               ; 8264: 88          .
    beq c8277                                                         ; 8265: f0 10       p.
    bne loop_c824b                                                    ; 8267: d0 e2       Pb  ; ALWAYS branch

; $8269 referenced 1 time by $8261
c8269
    lda #1                                                            ; 8269: a9 01       ).
    sta tempBlock+3                                                   ; 826b: 85 59       ..
    jsr gameKillEnemy                                                 ; 826d: 20 bc 76    .<.
    lda enemyHitType                                                  ; 8270: a5 91       %.
    bmi c8277                                                         ; 8272: 30 03       ..
    jsr gameAddScore                                                  ; 8274: 20 38 77    ...
; $8277 referenced 2 times by $8265, $8272
c8277
    ldx tempBlock+1                                                   ; 8277: a6 57       &.
    lda #0                                                            ; 8279: a9 00       ).
    sta lb31e,x                                                       ; 827b: 9d 1e b3    ..3
    sta zCollision                                                    ; 827e: 85 55       ..
; $8280 referenced 1 time by $8241
c8280
    ldx tempBlock+1                                                   ; 8280: a6 57       &.
    jmp c81e6                                                         ; 8282: 4c e6 81    .f.

; $8285 referenced 1 time by $713f
drawBullets
    ; On Entry:
    ;     audioFrame, bufferDraw, bulletIndex and zVramH are inputs
    lda #0                                                            ; 8285: a9 00       ).
    sta zScreenCol                                                    ; 8287: 85 53       ..
    ldx bulletIndex                                                   ; 8289: a6 88       &.
; $828b referenced 1 time by $8297
loop_c828b
    lda lb722,x                                                       ; 828b: bd 22 b7    =.7
    bne c82a4                                                         ; 828e: d0 14       P.
; $8290 referenced 1 time by $831d
c8290
    inx                                                               ; 8290: e8          h
    inc zScreenCol                                                    ; 8291: e6 53       f.
    lda zScreenCol                                                    ; 8293: a5 53       %.
    cmp #$40                                                          ; 8295: c9 40       I.
    bcc loop_c828b                                                    ; 8297: 90 f2       .r
    lda #0                                                            ; 8299: a9 00       ).
    sta lb722,x                                                       ; 829b: 9d 22 b7    ..7
    inx                                                               ; 829e: e8          h
    sta lb722,x                                                       ; 829f: 9d 22 b7    ..7
    clc                                                               ; 82a2: 18          .
    rts                                                               ; 82a3: 60          .

; $82a4 referenced 1 time by $828e
c82a4
    stx tempBlock+5                                                   ; 82a4: 86 5b       ..
    tay                                                               ; 82a6: a8          (
    lda zScreenCol                                                    ; 82a7: a5 53       %.
    tax                                                               ; 82a9: aa          *
    lsr                                                               ; 82aa: 4a          .
    clc                                                               ; 82ab: 18          .
    adc lab63,y                                                       ; 82ac: 79 63 ab    ..+
    sta l82fa                                                         ; 82af: 8d fa 82    .z.
    sta l82fd                                                         ; 82b2: 8d fd 82    .}.
    lda lac23,y                                                       ; 82b5: b9 23 ac    9.,
    adc zVramH                                                        ; 82b8: 65 52       ..
    sta l82fb                                                         ; 82ba: 8d fb 82    .{.
    sta l82fe                                                         ; 82bd: 8d fe 82    .~.
    txa                                                               ; 82c0: 8a          .
    and #1                                                            ; 82c1: 29 01       ..
    beq c82e0                                                         ; 82c3: f0 1b       p.
    txa                                                               ; 82c5: 8a          .
    cmp #$3f                                                          ; 82c6: c9 3f       I.
    bne c82d4                                                         ; 82c8: d0 0a       P.
    ldx #1                                                            ; 82ca: a2 01       ".
    stx tempBlock+1                                                   ; 82cc: 86 57       ..
    ldx #0                                                            ; 82ce: a2 00       ".
    lda #$78                                                          ; 82d0: a9 78       ).
    bne c82dc                                                         ; 82d2: d0 08       P.  ; ALWAYS branch

; $82d4 referenced 1 time by $82c8
c82d4
    ldx #3                                                            ; 82d4: a2 03       ".
    stx tempBlock+1                                                   ; 82d6: 86 57       ..
    ldx #1                                                            ; 82d8: a2 01       ".
    lda #$7f                                                          ; 82da: a9 7f       ).
; $82dc referenced 1 time by $82d2
c82dc
    sta tempBlock+6                                                   ; 82dc: 85 5c       ..
    bne c82f9                                                         ; 82de: d0 19       P.  ; ALWAYS branch

; $82e0 referenced 1 time by $82c3
c82e0
    txa                                                               ; 82e0: 8a          .
    cmp #$3e                                                          ; 82e1: c9 3e       I.
    bne c82ef                                                         ; 82e3: d0 0a       P.
    ldx #2                                                            ; 82e5: a2 02       ".
    stx tempBlock+1                                                   ; 82e7: 86 57       ..
    ldx #0                                                            ; 82e9: a2 00       ".
    lda #$7f                                                          ; 82eb: a9 7f       ).
    bne c82f7                                                         ; 82ed: d0 08       P.  ; ALWAYS branch

; $82ef referenced 1 time by $82e3
c82ef
    ldx #3                                                            ; 82ef: a2 03       ".
    stx tempBlock+1                                                   ; 82f1: 86 57       ..
    ldx #1                                                            ; 82f3: a2 01       ".
    lda #$0f                                                          ; 82f5: a9 0f       ).
; $82f7 referenced 1 time by $82ed
c82f7
    sta tempBlock+6                                                   ; 82f7: 85 5c       ..
; $82f9 referenced 2 times by $82de, $8316
c82f9
l82fa equ c82f9+1
l82fb equ c82f9+2
    eor lffff,x                                                       ; 82f9: 5d ff ff    ...
; $82fa referenced 1 time by $82af
; $82fb referenced 1 time by $82ba
c82fc
l82fd equ c82fc+1
l82fe equ c82fc+2
    sta lffff,x                                                       ; 82fc: 9d ff ff    ...
; $82fd referenced 1 time by $82b2
; $82fe referenced 1 time by $82bd
    and tempBlock+6                                                   ; 82ff: 25 5c       ..
    cmp tempBlock+6                                                   ; 8301: c5 5c       E.
    bne c8320                                                         ; 8303: d0 1b       P.
    dex                                                               ; 8305: ca          J
    bmi c8318                                                         ; 8306: 30 10       ..
    lda tempBlock+6                                                   ; 8308: a5 5c       %.
    cmp #$7f                                                          ; 830a: c9 7f       I.
    beq c8312                                                         ; 830c: f0 04       p.
    lda #$7f                                                          ; 830e: a9 7f       ).
    bne c8314                                                         ; 8310: d0 02       P.  ; ALWAYS branch

; $8312 referenced 1 time by $830c
c8312
    lda #$78                                                          ; 8312: a9 78       ).
; $8314 referenced 1 time by $8310
c8314
    sta tempBlock+6                                                   ; 8314: 85 5c       ..
    bne c82f9                                                         ; 8316: d0 e1       Pa  ; ALWAYS branch

; $8318 referenced 2 times by $8306, $8355
c8318
    inc zScreenCol                                                    ; 8318: e6 53       f.
    ldx tempBlock+5                                                   ; 831a: a6 5b       &.
    inx                                                               ; 831c: e8          h
    jmp c8290                                                         ; 831d: 4c 90 82    ...

; $8320 referenced 1 time by $8303
c8320
    lda zScreenCol                                                    ; 8320: a5 53       %.
    clc                                                               ; 8322: 18          .
    adc bufferDraw                                                    ; 8323: 65 87       ..
    tay                                                               ; 8325: a8          (
; $8326 referenced 1 time by $832e
loop_c8326
    lda lb622,y                                                       ; 8326: b9 22 b6    9.6
    bne c8332                                                         ; 8329: d0 07       P.
    iny                                                               ; 832b: c8          H
    dec tempBlock+1                                                   ; 832c: c6 57       F.
    bpl loop_c8326                                                    ; 832e: 10 f6       .v
    bmi c834e                                                         ; 8330: 30 1c       ..  ; ALWAYS branch

; $8332 referenced 1 time by $8329
c8332
    ldx tempBlock+5                                                   ; 8332: a6 5b       &.
    sec                                                               ; 8334: 38          .
    sbc lb722,x                                                       ; 8335: fd 22 b7    }.7
    bcc c834e                                                         ; 8338: 90 14       ..
    cmp #$10                                                          ; 833a: c9 10       I.
    bcs c834e                                                         ; 833c: b0 10       0.
    lda #1                                                            ; 833e: a9 01       ).
    sta tempBlock+3                                                   ; 8340: 85 59       ..
    sty zEnemyCol                                                     ; 8342: 84 54       ..
    jsr gameKillEnemy                                                 ; 8344: 20 bc 76    .<.
    lda enemyHitType                                                  ; 8347: a5 91       %.
    bmi c834e                                                         ; 8349: 30 03       ..
    jsr gameAddScore                                                  ; 834b: 20 38 77    ...
; $834e referenced 4 times by $8330, $8338, $833c, $8349
c834e
    ldx tempBlock+5                                                   ; 834e: a6 5b       &.
    lda #0                                                            ; 8350: a9 00       ).
    sta lb722,x                                                       ; 8352: 9d 22 b7    ..7
    beq c8318                                                         ; 8355: f0 c1       pA  ; ALWAYS branch

; $8357 referenced 1 time by $7145
drawExplosions
    ; On Entry:
    ;     bufferDraw, zCollision and zVramH are inputs
    ; On Exit:
    ;     C: clear
    lda #0                                                            ; 8357: a9 00       ).
    sta zScreenCol                                                    ; 8359: 85 53       ..
    ldx bufferDraw                                                    ; 835b: a6 87       &.
; $835d referenced 1 time by $8369
loop_c835d
    lda lb822,x                                                       ; 835d: bd 22 b8    =.8
    bne c8371                                                         ; 8360: d0 0f       P.
; $8362 referenced 1 time by $83ce
c8362
    inx                                                               ; 8362: e8          h
    inc zScreenCol                                                    ; 8363: e6 53       f.
    lda zScreenCol                                                    ; 8365: a5 53       %.
    cmp #$40                                                          ; 8367: c9 40       I.
    bcc loop_c835d                                                    ; 8369: 90 f2       .r
    lda #0                                                            ; 836b: a9 00       ).
    sta zCollision                                                    ; 836d: 85 55       ..
    clc                                                               ; 836f: 18          .
    rts                                                               ; 8370: 60          .

; $8371 referenced 1 time by $8360
c8371
    stx tempBlock+10                                                  ; 8371: 86 60       ..
    pha                                                               ; 8373: 48          .
    and #3                                                            ; 8374: 29 03       ..
    sta tempBlock+6                                                   ; 8376: 85 5c       ..
    pla                                                               ; 8378: 68          .
    and #$f8 ; 'x'                                                    ; 8379: 29 f8       .x
    sta tempBlock+2                                                   ; 837b: 85 58       ..
    lda #$10                                                          ; 837d: a9 10       ).
    sta tempBlock+5                                                   ; 837f: 85 5b       ..
    lda zScreenCol                                                    ; 8381: a5 53       %.
    and #1                                                            ; 8383: 29 01       ..
    beq c83a9                                                         ; 8385: f0 22       p.
    lda #3                                                            ; 8387: a9 03       ).
    sta tempBlock+8                                                   ; 8389: 85 5e       ..
    lda #$3f                                                          ; 838b: a9 3f       ).
    sec                                                               ; 838d: 38          .
    sbc zScreenCol                                                    ; 838e: e5 53       e.
    lsr                                                               ; 8390: 4a          .
    cmp #3                                                            ; 8391: c9 03       I.
    bcc c8397                                                         ; 8393: 90 02       ..
    lda #2                                                            ; 8395: a9 02       ).
; $8397 referenced 1 time by $8393
c8397
    sta tempBlock+3                                                   ; 8397: 85 59       ..
    ldx tempBlock+6                                                   ; 8399: a6 5c       &.
    ; Set l7f9c to the address at lad8b+X (low byte) and lad8f+X (high byte)
    lda lad8b,x                                                       ; 839b: bd 8b ad    =.-
    sta l7f9c                                                         ; 839e: 8d 9c 7f    ...
    lda lad8f,x                                                       ; 83a1: bd 8f ad    =.-
    sta l7f9d                                                         ; 83a4: 8d 9d 7f    ...
    bne c83c9                                                         ; 83a7: d0 20       P.
; $83a9 referenced 1 time by $8385
c83a9
    lda #2                                                            ; 83a9: a9 02       ).
    sta tempBlock+8                                                   ; 83ab: 85 5e       ..
    ldx tempBlock+6                                                   ; 83ad: a6 5c       &.
    ; Set l7f9c to the address at lad83+X (low byte) and lad87+X (high byte)
    lda lad83,x                                                       ; 83af: bd 83 ad    =.-
    sta l7f9c                                                         ; 83b2: 8d 9c 7f    ...
    lda lad87,x                                                       ; 83b5: bd 87 ad    =.-
    sta l7f9d                                                         ; 83b8: 8d 9d 7f    ...
    lda zScreenCol                                                    ; 83bb: a5 53       %.
    cmp #$3e                                                          ; 83bd: c9 3e       I.
    bcc c83c5                                                         ; 83bf: 90 04       ..
    lda #0                                                            ; 83c1: a9 00       ).
    beq c83c7                                                         ; 83c3: f0 02       p.  ; ALWAYS branch

; $83c5 referenced 1 time by $83bf
c83c5
    lda #1                                                            ; 83c5: a9 01       ).
; $83c7 referenced 1 time by $83c3
c83c7
    sta tempBlock+3                                                   ; 83c7: 85 59       ..
; $83c9 referenced 1 time by $83a7
c83c9
    jsr drawSprite                                                    ; 83c9: 20 77 7f    ...
    ldx tempBlock+10                                                  ; 83cc: a6 60       &.
    jmp c8362                                                         ; 83ce: 4c 62 83    ...

; $83d1 referenced 3 times by $6e0e, $70ec, $7139
drawEnemies
    ; On Entry:
    ;     Bit1Mask, Bit2Mask, Bit34Mask, Bit3Mask, Bit76Mask, bufferDraw,
    ;     terrainOrigin, zCollision and zVramH are inputs
    lda terrainOrigin                                                 ; 83d1: a5 7e       %.
    sta zScreenCol                                                    ; 83d3: 85 53       ..
    ldx bufferDraw                                                    ; 83d5: a6 87       &.
    stx zEnemyCol                                                     ; 83d7: 86 54       ..
; $83d9 referenced 2 times by $842c, $843b
c83d9
    lda lb522,x                                                       ; 83d9: bd 22 b5    =.5
    beq c842f                                                         ; 83dc: f0 51       p.
    sta tempBlock+1                                                   ; 83de: 85 57       ..
    bit Bit34Mask                                                     ; 83e0: 24 75       ..
    beq c83ec                                                         ; 83e2: f0 08       p.
    lda zScreenCol                                                    ; 83e4: a5 53       %.
    bit Bit1Mask                                                      ; 83e6: 24 6c       ..
    bne c842f                                                         ; 83e8: d0 45       P.
    lda tempBlock+1                                                   ; 83ea: a5 57       %.
; $83ec referenced 1 time by $83e2
c83ec
    bit Bit1Mask                                                      ; 83ec: 24 6c       ..
    bne c83fe                                                         ; 83ee: d0 0e       P.
    bit Bit2Mask                                                      ; 83f0: 24 6d       ..
    bne c83f9                                                         ; 83f2: d0 05       P.
    jsr drawMonster                                                   ; 83f4: 20 8e 81    ...
    bcc c840a                                                         ; 83f7: 90 11       ..
; $83f9 referenced 1 time by $83f2
c83f9
    jsr drawRadar                                                     ; 83f9: 20 6d 80    ...
    bcc c840a                                                         ; 83fc: 90 0c       ..
; $83fe referenced 1 time by $83ee
c83fe
    bit Bit2Mask                                                      ; 83fe: 24 6d       ..
    beq c8407                                                         ; 8400: f0 05       p.
    jsr drawNuke                                                      ; 8402: 20 36 81    ...
    bcc c840a                                                         ; 8405: 90 03       ..
; $8407 referenced 1 time by $8400
c8407
    jsr drawMissile                                                   ; 8407: 20 d9 80    .Y.
; $840a referenced 3 times by $83f7, $83fc, $8405
c840a
    lda gameMode                                                      ; 840a: a5 7b       %.
    cmp #2                                                            ; 840c: c9 02       I.
    clc                                                               ; 840e: 18          .
    beq c841a                                                         ; 840f: f0 09       p.
    lda zCollision                                                    ; 8411: a5 55       %.
    beq c841a                                                         ; 8413: f0 05       p.
    inc tempBlock+3                                                   ; 8415: e6 59       f.
    jsr gameKillEnemy                                                 ; 8417: 20 bc 76    .<.
; $841a referenced 2 times by $840f, $8413
c841a
    lda tempBlock+7                                                   ; 841a: a5 5d       %.
    adc zScreenCol                                                    ; 841c: 65 53       ..
    cmp #$40                                                          ; 841e: c9 40       I.
    bcs return_22                                                     ; 8420: b0 1c       0.
    sta zScreenCol                                                    ; 8422: 85 53       ..
    clc                                                               ; 8424: 18          .   ; Redundant instruction?
    lda tempBlock+7                                                   ; 8425: a5 5d       %.
    adc zEnemyCol                                                     ; 8427: 65 54       ..
    sta zEnemyCol                                                     ; 8429: 85 54       ..
    tax                                                               ; 842b: aa          *
    jmp c83d9                                                         ; 842c: 4c d9 83    .Y.

; $842f referenced 2 times by $83dc, $83e8
c842f
    inc zScreenCol                                                    ; 842f: e6 53       f.
    ldx zScreenCol                                                    ; 8431: a6 53       &.
    cpx #$40                                                          ; 8433: e0 40       `.
    bcs return_22                                                     ; 8435: b0 07       0.
    inc zEnemyCol                                                     ; 8437: e6 54       f.
    ldx zEnemyCol                                                     ; 8439: a6 54       &.
    jmp c83d9                                                         ; 843b: 4c d9 83    .Y.

; $843e referenced 2 times by $8420, $8435
return_22
    rts                                                               ; 843e: 60          .

; $843f referenced 87 times by $62de, $62f1, $630a, $631d, $6336, $6349, $6362, $6375, $63da, $6406, $6423, $6534, $6547, $655a, $656d, $6580, $6593, $65a6, $65b9, $65cc, $65e7, $65fd, $6613, $6699, $66ac, $66bf, $66d2, $6744, $6757, $676a, $677d, $6790, $67a3, $67b6, $67c9, $67dc, $67ef, $6802, $6815, $6828, $683b, $684e, $6861, $6874, $68a5, $6953, $6966, $6979, $6990, $69a5, $69cf, $69e2, $6a04, $6a2a, $6a4d, $6a60, $6a73, $6a86, $6a9d, $6ab3, $6b83, $6b96, $6ba9, $6bbc, $6bcf, $6be2, $6bf5, $6c4f, $6c62, $6c78, $6c8b, $6c9e, $6cb1, $6cc4, $6cd7, $6d1a, $6d31, $6d44, $6d5b, $6d71, $6d88, $6f8b, $7217, $7232, $761e, $8474, $8478
textOut
    ; On Entry:
    ;     tempBlock+1, tempBlock+10, tempBlock+11, tempBlock+12, tempBlock+14,
    ;     tempBlock+2 and zVramH are inputs
    ; On Exit:
    ;     Z: set
    ldy #0                                                            ; 843f: a0 00        .
    lda (tempBlock+1),y                                               ; 8441: b1 57       1.
    bne c8446                                                         ; 8443: d0 01       P.
    rts                                                               ; 8445: 60          .

; $8446 referenced 1 time by $8443
c8446
    jsr setFont                                                       ; 8446: 20 dc 84    .\.
    lda tempBlock+11                                                  ; 8449: a5 61       %.
    sta tempBlock+13                                                  ; 844b: 85 63       ..
; $844d referenced 1 time by $846e
c844d
    ldy tempBlock+13                                                  ; 844d: a4 63       $.
    lda lab63,y                                                       ; 844f: b9 63 ab    9.+
    adc tempBlock+10                                                  ; 8452: 65 60       ..
    sta l8464                                                         ; 8454: 8d 64 84    ...
    lda lac23,y                                                       ; 8457: b9 23 ac    9.,
    adc zVramH                                                        ; 845a: 65 52       ..
    sta l8465                                                         ; 845c: 8d 65 84    ...
    ldy tempBlock+6                                                   ; 845f: a4 5c       $.
    lda (tempBlock+4),y                                               ; 8461: b1 5a       1.
c8463
l8464 equ c8463+1
l8465 equ c8463+2
    sta lffff                                                         ; 8463: 8d ff ff    ...
; $8464 referenced 1 time by $8454
; $8465 referenced 1 time by $845c
    cpy #7                                                            ; 8466: c0 07       @.
    bcs c8470                                                         ; 8468: b0 06       0.
    inc tempBlock+6                                                   ; 846a: e6 5c       f.
    inc tempBlock+13                                                  ; 846c: e6 63       f.
    bne c844d                                                         ; 846e: d0 dd       P]
; $8470 referenced 1 time by $8468
c8470
    inc tempBlock+10                                                  ; 8470: e6 60       f.
    inc tempBlock+1                                                   ; 8472: e6 57       f.
    bne textOut                                                       ; 8474: d0 c9       PI
    inc tempBlock+2                                                   ; 8476: e6 58       f.
    bne textOut                                                       ; 8478: d0 c5       PE
; $847a referenced 6 times by $68c0, $68db, $68fb, $6919, $84bb, $84bf
textBigPrint
    ; On Entry:
    ;     tempBlock+1, tempBlock+12, tempBlock+13, tempBlock+14 and tempBlock+2 are
    ;     inputs
    ldy #0                                                            ; 847a: a0 00        .
    lda (tempBlock+1),y                                               ; 847c: b1 57       1.
    bne c8481                                                         ; 847e: d0 01       P.
    rts                                                               ; 8480: 60          .

; $8481 referenced 1 time by $847e
c8481
    jsr setFont                                                       ; 8481: 20 dc 84    .\.
    lda tempBlock+13                                                  ; 8484: a5 63       %.
    sta tempBlock+8                                                   ; 8486: 85 5e       ..
    inc tempBlock+6                                                   ; 8488: e6 5c       f.
; $848a referenced 1 time by $84a9
loop_c848a
    lda tempBlock+12                                                  ; 848a: a5 62       %.
    sta tempBlock+7                                                   ; 848c: 85 5d       ..
    ldx #6                                                            ; 848e: a2 06       ".
    stx tempBlock+3                                                   ; 8490: 86 59       ..
    ldy tempBlock+6                                                   ; 8492: a4 5c       $.
    lda (tempBlock+4),y                                               ; 8494: b1 5a       1.
    lsr                                                               ; 8496: 4a          .
    jsr c84c1                                                         ; 8497: 20 c1 84    .A.
    inc tempBlock+6                                                   ; 849a: e6 5c       f.
    ldy tempBlock+6                                                   ; 849c: a4 5c       $.
    cpy #7                                                            ; 849e: c0 07       @.
    bcs c84ab                                                         ; 84a0: b0 09       0.
    lda tempBlock+8                                                   ; 84a2: a5 5e       %.
    clc                                                               ; 84a4: 18          .   ; Redundant instruction?
    adc tempBlock+15                                                  ; 84a5: 65 65       ..
    sta tempBlock+8                                                   ; 84a7: 85 5e       ..
    bne loop_c848a                                                    ; 84a9: d0 df       P_
; $84ab referenced 1 time by $84a0
c84ab
    ; Add (tempBlock+14) * 6 + 2 to tempBlock+12
    lda tempBlock+14                                                  ; 84ab: a5 64       %.
    asl                                                               ; 84ad: 0a          .
    asl                                                               ; 84ae: 0a          .
    adc tempBlock+14                                                  ; 84af: 65 64       ..
    adc tempBlock+14                                                  ; 84b1: 65 64       ..
    adc #2                                                            ; 84b3: 69 02       ..
    adc tempBlock+12                                                  ; 84b5: 65 62       ..
    sta tempBlock+12                                                  ; 84b7: 85 62       ..
    inc tempBlock+1                                                   ; 84b9: e6 57       f.
    bne textBigPrint                                                  ; 84bb: d0 bd       P=
    inc tempBlock+2                                                   ; 84bd: e6 58       f.
    bne textBigPrint                                                  ; 84bf: d0 b9       P9
; $84c1 referenced 2 times by $8497, $84d9
c84c1
    ; On Entry:
    ;     A is an input
    ;     tempBlock+14, tempBlock+15, tempBlock+3, tempBlock+7, tempBlock+8 and zVramH
    ;     are inputs
    lsr                                                               ; 84c1: 4a          .
    pha                                                               ; 84c2: 48          .
    bcc c84cd                                                         ; 84c3: 90 08       ..
    clc                                                               ; 84c5: 18          .
    ldx tempBlock+7                                                   ; 84c6: a6 5d       &.
    ldy tempBlock+8                                                   ; 84c8: a4 5e       $.
    jsr drawPlotXY                                                    ; 84ca: 20 23 7f    ...
; $84cd referenced 1 time by $84c3
c84cd
    lda tempBlock+7                                                   ; 84cd: a5 5d       %.
    clc                                                               ; 84cf: 18          .
    adc tempBlock+14                                                  ; 84d0: 65 64       ..
    sta tempBlock+7                                                   ; 84d2: 85 5d       ..
    pla                                                               ; 84d4: 68          .
    dec tempBlock+3                                                   ; 84d5: c6 59       F.
    ldx tempBlock+3                                                   ; 84d7: a6 59       &.
    bne c84c1                                                         ; 84d9: d0 e6       Pf
    rts                                                               ; 84db: 60          .

; $84dc referenced 3 times by $6f92, $8446, $8481
setFont
    ; On Entry:
    ;     A: 1 to $ff
    ;     Y: 0
    ; On Exit:
    ;     tempBlock+6: 0
    sty tempBlock+6                                                   ; 84dc: 84 5c       ..  ; Y=0
    ; Set tempBlock+4 to (A - $20) * 8 + $a77d (16 bits)
    sty tempBlock+5                                                   ; 84de: 84 5b       ..
    sty tempBlock+4                                                   ; 84e0: 84 5a       ..
    sec                                                               ; 84e2: 38          .
    sbc #$20                                                          ; 84e3: e9 20       i.
    asl                                                               ; 84e5: 0a          .
    rol tempBlock+5                                                   ; 84e6: 26 5b       ..
    asl                                                               ; 84e8: 0a          .
    rol tempBlock+5                                                   ; 84e9: 26 5b       ..
    asl                                                               ; 84eb: 0a          .
    rol tempBlock+5                                                   ; 84ec: 26 5b       ..
    adc #$7d                                                          ; 84ee: 69 7d       ..
    sta tempBlock+4                                                   ; 84f0: 85 5a       ..
    lda #$a7 ; '''                                                    ; 84f2: a9 a7       )'
    adc tempBlock+5                                                   ; 84f4: 65 5b       ..
    sta tempBlock+5                                                   ; 84f6: 85 5b       ..
    rts                                                               ; 84f8: 60          .

; $84f9 referenced 3 times by $63b1, $69f1, $6a17
textBCDtoSZ
    ; On Entry:
    ;     X: 0 or 1
    ;     Y: 1 or 3
    ;     Bit8765Mask, tempBlock+1 and tempBlock+2 are inputs
    stx tempBlock+3                                                   ; 84f9: 86 59       ..
    dey                                                               ; 84fb: 88          .
    ldx #0                                                            ; 84fc: a2 00       ".
; $84fe referenced 1 time by $8518
loop_c84fe
    lda #$20                                                          ; 84fe: a9 20       ).
    sta lb300,x                                                       ; 8500: 9d 00 b3    ..3
    sta lb301,x                                                       ; 8503: 9d 01 b3    ..3
    lda (tempBlock+1),y                                               ; 8506: b1 57       1.
    bit Bit8765Mask                                                   ; 8508: 24 78       ..
    bne c8529                                                         ; 850a: d0 1d       P.
    inx                                                               ; 850c: e8          h
    and #$0f                                                          ; 850d: 29 0f       ..
    beq c8516                                                         ; 850f: f0 05       p.
    jsr sub_c8540                                                     ; 8511: 20 40 85    ...
    bne c852c                                                         ; 8514: d0 16       P.
; $8516 referenced 1 time by $850f
c8516
    inx                                                               ; 8516: e8          h
    dey                                                               ; 8517: 88          .
    bpl loop_c84fe                                                    ; 8518: 10 e4       .d
    ldy tempBlock+3                                                   ; 851a: a4 59       $.
    beq c852f                                                         ; 851c: f0 11       p.
    dex                                                               ; 851e: ca          J
    lda #$30                                                          ; 851f: a9 30       ).
    sta lb300,x                                                       ; 8521: 9d 00 b3    ..3
    inx                                                               ; 8524: e8          h
    bne c852f                                                         ; 8525: d0 08       P.
; $8527 referenced 1 time by $852d
loop_c8527
    lda (tempBlock+1),y                                               ; 8527: b1 57       1.
; $8529 referenced 1 time by $850a
c8529
    jsr sub_c8535                                                     ; 8529: 20 35 85    ...
; $852c referenced 1 time by $8514
c852c
    dey                                                               ; 852c: 88          .
    bpl loop_c8527                                                    ; 852d: 10 f8       .x
; $852f referenced 2 times by $851c, $8525
c852f
    lda #0                                                            ; 852f: a9 00       ).
    sta lb300,x                                                       ; 8531: 9d 00 b3    ..3
    rts                                                               ; 8534: 60          .

; $8535 referenced 1 time by $8529
sub_c8535
    ; On Entry:
    ;     A and X are inputs
    ; On Exit:
    ;     Y is preserved
    pha                                                               ; 8535: 48          .
    lsr                                                               ; 8536: 4a          .
    lsr                                                               ; 8537: 4a          .
    lsr                                                               ; 8538: 4a          .
    lsr                                                               ; 8539: 4a          .
    jsr sub_c8540                                                     ; 853a: 20 40 85    ...
    pla                                                               ; 853d: 68          .
    and #$0f                                                          ; 853e: 29 0f       ..
; $8540 referenced 2 times by $8511, $853a
sub_c8540
    ; On Entry:
    ;     A: 0 to $0f
    ;     X is an input
    ; On Exit:
    ;     Y is preserved
    ora #$30                                                          ; 8540: 09 30       ..
    sta lb300,x                                                       ; 8542: 9d 00 b3    ..3
    inx                                                               ; 8545: e8          h
    rts                                                               ; 8546: 60          .

; $8547 referenced 1 time by $6d75
toHex
    ; On Entry:
    ;     A is an input
    ldx #0                                                            ; 8547: a2 00       ".
    pha                                                               ; 8549: 48          .
    lsr                                                               ; 854a: 4a          .
    lsr                                                               ; 854b: 4a          .
    lsr                                                               ; 854c: 4a          .
    lsr                                                               ; 854d: 4a          .
    jsr sub_c8552                                                     ; 854e: 20 52 85    ...
    pla                                                               ; 8551: 68          .
; $8552 referenced 1 time by $854e
sub_c8552
    ; On Entry:
    ;     A and X are inputs
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    and #$0f                                                          ; 8552: 29 0f       ..
    cmp #$0a                                                          ; 8554: c9 0a       I.
    bcc c855a                                                         ; 8556: 90 02       ..
    adc #6                                                            ; 8558: 69 06       ..  ; Carry is set, so adding 7
; $855a referenced 1 time by $8556
c855a
    adc #$30                                                          ; 855a: 69 30       ..
    sta lb319,x                                                       ; 855c: 9d 19 b3    ..3
    inx                                                               ; 855f: e8          h
    rts                                                               ; 8560: 60          .

; $8561 referenced 1 time by $6d05
saveWorld
    lda #$23                                                          ; 8561: a9 23       ).
    sta lb2a1                                                         ; 8563: 8d a1 b2    .!2
    lda #$8c                                                          ; 8566: a9 8c       ).
    sta lb2a2                                                         ; 8568: 8d a2 b2    ."2
    lda #$5a                                                          ; 856b: a9 5a       ).
    sta lb2a3                                                         ; 856d: 8d a3 b2    .#2
    lda #$1b                                                          ; 8570: a9 1b       ).
    sta lb2a4                                                         ; 8572: 8d a4 b2    .$2
    jmp saveFile                                                      ; 8575: 4c ef 85    .o.

; $8578 referenced 1 time by $6cfd
loadWorld
    lda #$23                                                          ; 8578: a9 23       ).
    sta lb299                                                         ; 857a: 8d 99 b2    ..2
    lda #$8c                                                          ; 857d: a9 8c       ).
    sta lb29a                                                         ; 857f: 8d 9a b2    ..2
    lda #$5a                                                          ; 8582: a9 5a       ).
    sta lb29b                                                         ; 8584: 8d 9b b2    ..2
    lda #$1b                                                          ; 8587: a9 1b       ).
    sta lb29c                                                         ; 8589: 8d 9c b2    ..2
    jmp loadFile                                                      ; 858c: 4c 1a 86    ...

; $858f referenced 1 time by $6b14
saveHighScores
    jsr setHighScoreFileNames                                         ; 858f: 20 c3 85    .C.
    lda #$ca ; 'J'                                                    ; 8592: a9 ca       )J
    sta lb2a1                                                         ; 8594: 8d a1 b2    .!2
    lda #$b2 ; '2'                                                    ; 8597: a9 b2       )2
    sta lb2a2                                                         ; 8599: 8d a2 b2    ."2
    lda #$32                                                          ; 859c: a9 32       ).
    sta lb2a3                                                         ; 859e: 8d a3 b2    .#2
    lda #0                                                            ; 85a1: a9 00       ).
    sta lb2a4                                                         ; 85a3: 8d a4 b2    .$2
    jmp saveFile                                                      ; 85a6: 4c ef 85    .o.

; $85a9 referenced 1 time by $866f
loadHighScores
    ; On Entry:
    ;     pathPos is an input
    jsr setHighScoreFileNames                                         ; 85a9: 20 c3 85    .C.
    lda #$ca ; 'J'                                                    ; 85ac: a9 ca       )J
    sta lb299                                                         ; 85ae: 8d 99 b2    ..2
    lda #$b2 ; '2'                                                    ; 85b1: a9 b2       )2
    sta lb29a                                                         ; 85b3: 8d 9a b2    ..2
    lda #$32                                                          ; 85b6: a9 32       ).
    sta lb29b                                                         ; 85b8: 8d 9b b2    ..2
    lda #0                                                            ; 85bb: a9 00       ).
    sta lb29c                                                         ; 85bd: 8d 9c b2    ..2
    jmp loadFile                                                      ; 85c0: 4c 1a 86    ...

; $85c3 referenced 2 times by $858f, $85a9
setHighScoreFileNames
    ; On Entry:
    ;     pathPos is an input
    ldx pathPos                                                       ; 85c3: a6 95       &.
    ldy #0                                                            ; 85c5: a0 00        .
; $85c7 referenced 1 time by $85d1
loop_c85c7
    lda l8c19,y                                                       ; 85c7: b9 19 8c    9..
    sta pathname,x                                                    ; 85ca: 9d 80 02    ...
    beq c85d3                                                         ; 85cd: f0 04       p.
    iny                                                               ; 85cf: c8          H
    inx                                                               ; 85d0: e8          h
    bne loop_c85c7                                                    ; 85d1: d0 f4       Pt
; $85d3 referenced 1 time by $85cd
c85d3
    stx pathname                                                      ; 85d3: 8e 80 02    ...
    dec pathname                                                      ; 85d6: ce 80 02    N..
    rts                                                               ; 85d9: 60          .

; $85da referenced 1 time by $6cef
setWorldFileName
    ; On Entry:
    ;     Y is an input
    ;     pathPos, zWorldPtr and zWorldPtr+1 are inputs
    tya                                                               ; 85da: 98          .
    clc                                                               ; 85db: 18          .   ; Technically not needed, given the existing callers
    adc pathPos                                                       ; 85dc: 65 95       ..
    tax                                                               ; 85de: aa          *
    stx pathname                                                      ; 85df: 8e 80 02    ...
    dec pathname                                                      ; 85e2: ce 80 02    N..
; $85e5 referenced 1 time by $85ec
loop_c85e5
    lda (zWorldPtr),y                                                 ; 85e5: b1 50       1.
    sta pathname,x                                                    ; 85e7: 9d 80 02    ...
    dex                                                               ; 85ea: ca          J
    dey                                                               ; 85eb: 88          .
    bpl loop_c85e5                                                    ; 85ec: 10 f7       .w
    rts                                                               ; 85ee: 60          .

; $85ef referenced 2 times by $8575, $85a6
saveFile
    jsr MLI                                                           ; 85ef: 20 00 bf    ..? ; ProDOS: create a file
    dfb MLI_CREATE                                                    ; 85f2: c0          @
    da create_params                                                  ; 85f3: 85 b2       .2

    jsr MLI                                                           ; 85f5: 20 00 bf    ..? ; ProDOS: open a file
    dfb MLI_OPEN                                                      ; 85f8: c8          H
    da open_params                                                    ; 85f9: 91 b2       .2

    bcc c8600                                                         ; 85fb: 90 03       ..
    jmp return_23                                                     ; 85fd: 4c 19 86    ...

; $8600 referenced 1 time by $85fb
c8600
    lda open_ref                                                      ; 8600: ad 96 b2    -.2
    sta write_ref                                                     ; 8603: 8d a0 b2    . 2
    sta close_ref                                                     ; 8606: 8d a8 b2    .(2
    jsr MLI                                                           ; 8609: 20 00 bf    ..? ; ProDOS: write to a file
    dfb MLI_WRITE                                                     ; 860c: cb          K
    da write_params                                                   ; 860d: 9f b2       .2

    bcs return_23                                                     ; 860f: b0 08       0.
    jsr MLI                                                           ; 8611: 20 00 bf    ..? ; ProDOS: close a file
    dfb MLI_CLOSE                                                     ; 8614: cc          L
    da close_params                                                   ; 8615: a7 b2       '2

    bcs return_23                                                     ; 8617: b0 00       0.
; $8619 referenced 3 times by $85fd, $860f, $8617
return_23
    rts                                                               ; 8619: 60          .

; $861a referenced 2 times by $858c, $85c0
loadFile
    jsr MLI                                                           ; 861a: 20 00 bf    ..? ; ProDOS: open a file
    dfb MLI_OPEN                                                      ; 861d: c8          H
    da open_params                                                    ; 861e: 91 b2       .2

    bcc c8625                                                         ; 8620: 90 03       ..
    jmp return_24                                                     ; 8622: 4c 3e 86    ...

; $8625 referenced 1 time by $8620
c8625
    lda open_ref                                                      ; 8625: ad 96 b2    -.2
    sta read_ref                                                      ; 8628: 8d 98 b2    ..2
    sta close_ref                                                     ; 862b: 8d a8 b2    .(2
    jsr MLI                                                           ; 862e: 20 00 bf    ..? ; ProDOS: read from a file
    dfb MLI_READ                                                      ; 8631: ca          J
    da read_params                                                    ; 8632: 97 b2       .2

    bcs return_24                                                     ; 8634: b0 08       0.
    jsr MLI                                                           ; 8636: 20 00 bf    ..? ; ProDOS: close a file
    dfb MLI_CLOSE                                                     ; 8639: cc          L
    da close_params                                                   ; 863a: a7 b2       '2

    bcs return_24                                                     ; 863c: b0 00       0.
; $863e referenced 3 times by $8622, $8634, $863c
return_24
    rts                                                               ; 863e: 60          .

; $863f referenced 1 time by $6000
main
    jsr mainGameSetup                                                 ; 863f: 20 56 86    ...
; $8642 referenced 1 time by $8645
loop_c8642
    jsr inputCheckForInput                                            ; 8642: 20 68 62    ...
    beq loop_c8642                                                    ; 8645: f0 fb       p{
    jsr drawClearScreen                                               ; 8647: 20 38 7e    ...
    jsr drawPresent                                                   ; 864a: 20 e7 79    .g.
; $864d referenced 1 time by $8653
loop_c864d
    jsr uiTitleScreen                                                 ; 864d: 20 a5 62    .%.
    jsr uiMainMenu                                                    ; 8650: 20 21 65    ...
    jmp loop_c864d                                                    ; 8653: 4c 4d 86    ...

; $8656 referenced 1 time by $863f
mainGameSetup
    lda #0                                                            ; 8656: a9 00       ).
    sta backLayer                                                     ; 8658: 85 8f       ..
    sta audioFrame                                                    ; 865a: 85 97       ..
    sta numPlayers                                                    ; 865c: 85 79       ..
    lda pathname                                                      ; 865e: ad 80 02    -..
    tax                                                               ; 8661: aa          *
    ; Search X bytes from pathname + 1 for $2f
; $8662 referenced 1 time by $866a
loop_c8662
    lda pathname,x                                                    ; 8662: bd 80 02    =..
    cmp #$2f                                                          ; 8665: c9 2f       I.
    beq c866c                                                         ; 8667: f0 03       p.
    dex                                                               ; 8669: ca          J
    bne loop_c8662                                                    ; 866a: d0 f6       Pv
; $866c referenced 1 time by $8667
c866c
    inx                                                               ; 866c: e8          h
    stx pathPos                                                       ; 866d: 86 95       ..
    jsr loadHighScores                                                ; 866f: 20 a9 85    .).
    bcc c868d                                                         ; 8672: 90 19       ..
    ldx #$22                                                          ; 8674: a2 22       ".
; $8676 referenced 1 time by $8681
loop_c8676
    lda lb2d9,x                                                       ; 8676: bd d9 b2    =Y2
    beq c8680                                                         ; 8679: f0 05       p.
    lda #$20                                                          ; 867b: a9 20       ).
    sta lb2d9,x                                                       ; 867d: 9d d9 b2    .Y2
; $8680 referenced 1 time by $8679
c8680
    dex                                                               ; 8680: ca          J
    bpl loop_c8676                                                    ; 8681: 10 f3       .s
    ; Clear 15 bytes of memory at lb2ca
    lda #0                                                            ; 8683: a9 00       ).
    ldx #$0e                                                          ; 8685: a2 0e       ".
; $8687 referenced 1 time by $868b
loop_c8687
    sta lb2ca,x                                                       ; 8687: 9d ca b2    .J2 ; A=0
    dex                                                               ; 868a: ca          J
    bpl loop_c8687                                                    ; 868b: 10 fa       .z
; $868d referenced 1 time by $8672
c868d
    lda #$71                                                          ; 868d: a9 71       ).
    sta audioMask                                                     ; 868f: 85 96       ..
    ; Copy 13 bytes of memory from lad9f to Bit1Mask
    ldx #$0c                                                          ; 8691: a2 0c       ".
; $8693 referenced 1 time by $8699
loop_c8693
    lda lad9f,x                                                       ; 8693: bd 9f ad    =.-
    sta Bit1Mask,x                                                    ; 8696: 95 6c       ..
    dex                                                               ; 8698: ca          J
    bpl loop_c8693                                                    ; 8699: 10 f8       .x
    rts                                                               ; 869b: 60          .

    dfb $53, $74, $61, $67, $65, $20, $20, $2e, $20, $50, $6c, $61    ; 869c: 53 74 61... ...
    dfb $79, $65, $72, $20, $2d, $20, $2d, $20, $53, $63, $6f, $72    ; 86a8: 79 65 72... ...
    dfb $65, $20, $20, $20, $20, $20, $20, $30,   0, $44, $61, $6e    ; 86b4: 65 20 20... ...
    dfb $67, $65, $72,   0, $53, $68, $69, $70, $73,   0, $54, $72    ; 86c0: 67 65 72... ...
    dfb $61, $69, $6e, $65, $72,   0, $50, $20, $4c, $20, $41, $20    ; 86cc: 61 69 6e... ...
    dfb $59, $20, $45, $20, $52, $20, $20,   0, $48, $69, $67, $68    ; 86d8: 59 20 45... ...
    dfb $20, $20, $53, $63, $6f, $72, $65, $73,   0, $20, $57, $72    ; 86e4: 20 20 53... ...
    dfb $69, $74, $74, $65, $6e, $20, $62, $79, $20, $2d, $20, $50    ; 86f0: 69 74 74... ...
    dfb $68, $69, $6c, $69, $70, $20, $4d, $69, $74, $63, $68, $65    ; 86fc: 68 69 6c... ...
    dfb $6c, $6c, $20, $2d, $20,   0, $2a, $2a, $20, $43, $6f, $70    ; 8708: 6c 6c 20... ...
    dfb $79, $72, $69, $67, $68, $74, $20, $20, $22, $42, $65, $61    ; 8714: 79 72 69... ...
    dfb $6d, $20, $53, $6f, $66, $74, $77, $61, $72, $65, $22, $20    ; 8720: 6d 20 53... ...
    dfb $2a, $2a,   0, $20, $20, $20, $20, $20, $20, $41, $70, $70    ; 872c: 2a 2a 00... ...
    dfb $6c, $65, $20, $49, $49, $20, $76, $65, $72, $73, $69, $6f    ; 8738: 6c 65 20... ...
    dfb $6e, $20, $62, $79, $20, $20, $20, $20, $20, $20, $20,   0    ; 8744: 6e 20 62... ...
    dfb $20, $20, $20, $20, $53, $74, $65, $66, $61, $6e, $20, $57    ; 8750: 20 20 20... ...
    dfb $65, $73, $73, $65, $6c, $73, $2c, $20, $44, $65, $63, $20    ; 875c: 65 73 73... ...
    dfb $32, $30, $31, $39, $20, $20, $20, $20,   0, $20, $20, $20    ; 8768: 32 30 31... ...
    dfb $20, $20, $4c, $6f, $74, $73, $20, $6f, $66, $20, $67, $72    ; 8774: 20 20 4c... ...
    dfb $65, $61, $74, $20, $41, $70, $70, $6c, $65, $20, $49, $49    ; 8780: 65 61 74... ...
    dfb $20, $20, $20, $20, $20,   0, $20, $20, $20, $53, $75, $70    ; 878c: 20 20 20... ...
    dfb $70, $6f, $72, $74, $20, $66, $72, $6f, $6d, $20, $4f, $6c    ; 8798: 70 6f 72... ...
    dfb $69, $76, $65, $72, $20, $53, $63, $68, $6d, $69, $64, $74    ; 87a4: 69 76 65... ...
    dfb $20, $20,   0, $20, $20, $20, $20, $20, $20, $20, $20, $53    ; 87b0: 20 20 00... ...
    dfb $6f, $75, $72, $63, $65, $20, $6f, $6e, $20, $47, $69, $74    ; 87bc: 6f 75 72... ...
    dfb $48, $75, $62, $3a, $20, $20, $20, $20, $20, $20, $20,   0    ; 87c8: 48 75 62... ...
    dfb $20, $20, $20, $20, $20, $53, $74, $65, $77, $42, $43, $2f    ; 87d4: 20 20 20... ...
    dfb $70, $65, $6e, $65, $74, $72, $61, $74, $6f, $72, $2d, $61    ; 87e0: 70 65 6e... ...
    dfb $70, $70, $6c, $65, $32, $20, $20, $20,   0, $2a, $2a, $2a    ; 87ec: 70 70 6c... ...
    dfb $2a, $2a, $2a, $2a, $2a, $2a, $2a, $20, $47, $41, $4d, $45    ; 87f8: 2a 2a 2a... ...
    dfb $20, $20, $4f, $56, $45, $52, $20, $2a, $2a, $2a, $2a, $2a    ; 8804: 20 20 4f... ...
    dfb $2a, $2a, $2a, $2a, $2a,   0, $49, $4e, $53, $54, $52, $55    ; 8810: 2a 2a 2a... ...
    dfb $43, $54, $49, $4f, $4e, $53,   0, $50, $52, $45, $53, $53    ; 881c: 43 54 49... ...
    dfb   0, $2d, $2d, $2d, $2d, $2d,   0, $22, $31, $22, $20, $4f    ; 8828: 00 2d 2d... ...
    dfb $52, $20, $22, $32, $22, $20, $46, $4f, $52, $20, $4e, $55    ; 8834: 52 20 22... ...
    dfb $4d, $42, $45, $52, $20, $4f, $46, $20, $50, $4c, $41, $59    ; 8840: 4d 42 45... ...
    dfb $45, $52, $53,   0, $22, $54, $22, $20, $20, $46, $4f, $52    ; 884c: 45 52 53... ...
    dfb $20, $54, $52, $41, $49, $4e, $49, $4e, $47, $20, $43, $4f    ; 8858: 20 54 52... ...
    dfb $4e, $54, $52, $4f, $4c, $20, $43, $45, $4e, $54, $45, $52    ; 8864: 4e 54 52... ...
    dfb   0, $22, $45, $22, $20, $46, $4f, $52, $20, $54, $48, $45    ; 8870: 00 22 45... ...
    dfb $20, $4c, $41, $4e, $44, $53, $43, $41, $50, $45, $20, $45    ; 887c: 20 4c 41... ...
    dfb $44, $49, $54, $4f, $52,   0, $22, $4c, $22, $20, $20, $54    ; 8888: 44 49 54... ...
    dfb $4f, $20, $4c, $4f, $41, $44, $20, $41, $4e, $4f, $54, $48    ; 8894: 4f 20 4c... ...
    dfb $45, $52, $20, $4c, $41, $4e, $44, $53, $43, $41, $50, $45    ; 88a0: 45 52 20... ...
    dfb   0, $22, $53, $22, $20, $53, $45, $54, $20, $41, $55, $44    ; 88ac: 00 22 53... ...
    dfb $49, $4f, $3a, $20,   0, $22, $51, $22, $20, $51, $55, $49    ; 88b8: 49 4f 3a... ...
    dfb $54,   0, $45, $4e, $47, $49, $4e, $45, $2c, $20, $53, $46    ; 88c4: 54 00 45... ...
    dfb $58,   0, $53, $46, $58, $20, $20, $20, $20, $20, $20, $20    ; 88d0: 58 00 53... ...
    dfb $20,   0, $4e, $4f, $4e, $45, $20, $20, $20, $20, $20, $20    ; 88dc: 20 00 4e... ...
    dfb $20,   0, $54, $52, $41, $49, $4e, $49, $4e, $47, $20, $4d    ; 88e8: 20 00 54... ...
    dfb $4f, $44, $45,   0, $50, $52, $45, $53, $53, $20, $4e, $55    ; 88f4: 4f 44 45... ...
    dfb $4d, $42, $45, $52, $20, $4f, $46, $20, $44, $45, $53, $49    ; 8900: 4d 42 45... ...
    dfb $52, $45, $44, $20, $53, $54, $41, $47, $45,   0, $28, $31    ; 890c: 52 45 44... ...
    dfb $20, $2d, $20, $34, $29, $20, $54, $4f, $20, $53, $54, $41    ; 8918: 20 2d 20... ...
    dfb $52, $54, $2e,   0, $45, $53, $43, $20, $74, $6f, $20, $62    ; 8924: 52 54 2e... ...
    dfb $61, $63, $6b, $20, $75, $70, $20, $6f, $72, $20, $65, $78    ; 8930: 61 63 6b... ...
    dfb $69, $74, $20, $6d, $6f, $64, $65,   0, $53, $54, $41, $47    ; 893c: 69 74 20... ...
    dfb $45,   0, $50, $52, $45, $53, $53, $20, $27, $43, $27, $20    ; 8948: 45 00 50... ...
    dfb $46, $4f, $52, $20, $20, $86, $20, $43, $4f, $4d, $4d, $41    ; 8954: 46 4f 52... ...
    dfb $4e, $44, $20, $53, $55, $4d, $4d, $41, $52, $59,   0, $42    ; 8960: 4e 44 20... ...
    dfb $52, $55, $53, $48, $3a, $20,   0, $54, $45, $52, $52, $41    ; 896c: 52 55 53... ...
    dfb $49, $4e,   0, $45, $4e, $45, $4d, $49, $45, $53,   0, $85    ; 8978: 49 4e 00... ...
    dfb   0, $4c, $41, $4e, $44, $53, $43, $41, $50, $45, $20, $45    ; 8984: 00 4c 41... ...
    dfb $44, $49, $54, $4f, $52, $20, $43, $4f, $4d, $4d, $41, $4e    ; 8990: 44 49 54... ...
    dfb $44, $53,   0, $2d, $2d, $2d, $2d, $2d, $2d, $2d, $2d, $2d    ; 899c: 44 53 00... ...
    dfb $20, $2d, $2d, $2d, $2d, $2d, $2d, $20, $2d, $2d, $2d, $2d    ; 89a8: 20 2d 2d... ...
    dfb $2d, $2d, $2d, $2d,   0, $4a, $4f, $59, $53, $54, $49, $43    ; 89b4: 2d 2d 2d... ...
    dfb $4b, $2d, $20, $4d, $4f, $56, $45, $20, $54, $48, $45, $20    ; 89c0: 4b 2d 20... ...
    dfb $43, $55, $52, $53, $4f, $52,   0, $4b, $42, $44, $2d, $42    ; 89cc: 43 55 52... ...
    dfb $20, $20, $20, $2d, $20, $54, $4f, $47, $47, $4c, $45, $20    ; 89d8: 20 20 20... ...
    dfb $42, $45, $54, $57, $45, $45, $4e, $20, $54, $45, $52, $52    ; 89e4: 42 45 54... ...
    dfb $41, $49, $4e,   0, $20, $20, $20, $20, $20, $20, $20, $20    ; 89f0: 41 49 4e... ...
    dfb $20, $20, $41, $4e, $44, $20, $45, $4e, $45, $4d, $59, $20    ; 89fc: 20 20 41... ...
    dfb $42, $52, $55, $53, $48, $45, $53,   0, $53, $50, $41, $43    ; 8a08: 42 52 55... ...
    dfb $45, $20, $20, $20, $2d, $20, $43, $4f, $4e, $54, $49, $4e    ; 8a14: 45 20 20... ...
    dfb $49, $4f, $55, $53, $20, $4d, $4f, $56, $45, $4d, $45, $4e    ; 8a20: 49 4f 55... ...
    dfb $54,   0,   0, $4a, $4f, $59, $42, $54, $4e, $31, $20, $2d    ; 8a2c: 54 00 00... ...
    dfb $20, $53, $45, $54, $20, $54, $45, $52, $52, $41, $49, $4e    ; 8a38: 20 53 45... ...
    dfb $20, $54, $4f, $50,   0, $20, $20, $20, $20, $20, $20, $20    ; 8a44: 20 54 4f... ...
    dfb $20, $20, $20, $4f, $52, $20, $50, $4c, $41, $43, $45, $20    ; 8a50: 20 20 20... ...
    dfb $41, $20, $4d, $49, $53, $53, $49, $4c, $45,   0, $4a, $4f    ; 8a5c: 41 20 4d... ...
    dfb $59, $42, $54, $4e, $30, $20, $2d, $20, $53, $45, $54, $20    ; 8a68: 59 42 54... ...
    dfb $54, $45, $52, $52, $41, $49, $4e, $20, $42, $4f, $54, $54    ; 8a74: 54 45 52... ...
    dfb $4f, $4d, $20, $4f, $52,   0, $20, $20, $20, $20, $20, $20    ; 8a80: 4f 4d 20... ...
    dfb $20, $20, $20, $20, $50, $4c, $41, $43, $45, $20, $41, $20    ; 8a8c: 20 20 20... ...
    dfb $52, $41, $44, $41, $52,   0, $31, $20, $2d, $20, $35, $20    ; 8a98: 52 41 44... ...
    dfb $20, $20, $2d, $20, $53, $4b, $49, $50, $20, $54, $4f, $20    ; 8aa4: 20 20 2d... ...
    dfb $53, $54, $41, $47, $45,   0, $53, $20, $20, $20, $20, $20    ; 8ab0: 53 54 41... ...
    dfb $20, $20, $2d, $20, $53, $41, $56, $45, $20, $54, $48, $49    ; 8abc: 20 20 2d... ...
    dfb $53, $20, $57, $4f, $52, $4c, $44,   0, $4c, $20, $20, $20    ; 8ac8: 53 20 57... ...
    dfb $20, $20, $20, $20, $2d, $20, $4c, $4f, $41, $44, $20, $41    ; 8ad4: 20 20 20... ...
    dfb $20, $57, $4f, $52, $4c, $44,   0, $45, $52, $41, $53, $45    ; 8ae0: 20 57 4f... ...
    dfb $20, $45, $4e, $45, $4d, $49, $45, $53, $20, $55, $53, $49    ; 8aec: 20 45 4e... ...
    dfb $4e, $47, $20, $41, $2f, $42,   0, $57, $49, $54, $48, $20    ; 8af8: 4e 47 20... ...
    dfb $54, $48, $45, $20, $45, $4e, $45, $4d, $49, $45, $53, $20    ; 8b04: 54 48 45... ...
    dfb $42, $52, $55, $53, $48,   0, $45, $53, $43, $20, $2d, $20    ; 8b10: 42 52 55... ...
    dfb $45, $4e, $44, $20, $54, $48, $45, $20, $45, $44, $49, $54    ; 8b1c: 45 4e 44... ...
    dfb $20, $53, $45, $53, $53, $49, $4f, $4e,   0, $42, $4f, $4e    ; 8b28: 20 53 45... ...
    dfb $55, $53,   0, $50, $4f, $49, $4e, $54, $53,   0, $31, $30    ; 8b34: 55 53 00... ...
    dfb $30, $30,   0, $57, $4f, $57,   0, $48, $4f, $4d, $45,   0    ; 8b40: 30 30 00... ...
    dfb $2a, $2a, $2a, $2a, $2a, $20, $20, $20, $43, $4f, $4e, $47    ; 8b4c: 2a 2a 2a... ...
    dfb $52, $41, $54, $55, $4c, $41, $54, $49, $4f, $4e, $53, $20    ; 8b58: 52 41 54... ...
    dfb $20, $20, $20, $2a, $2a, $2a, $2a, $2a,   0, $50, $4c, $41    ; 8b64: 20 20 20... ...
    dfb $59, $45, $52, $20, $2d, $2d, $20,   0, $59, $6f, $75, $72    ; 8b70: 59 45 52... ...
    dfb $20, $73, $63, $6f, $72, $65, $20, $69, $73, $20, $69, $6e    ; 8b7c: 20 73 63... ...
    dfb $20, $74, $68, $65, $20, $74, $6f, $70, $20, $35,   0, $50    ; 8b88: 20 74 68... ...
    dfb $6c, $65, $61, $73, $65, $20, $74, $79, $70, $65, $20, $69    ; 8b94: 6c 65 61... ...
    dfb $6e, $20, $79, $6f, $75, $72, $20, $6e, $61, $6d, $65,   0    ; 8ba0: 6e 20 79... ...
    dfb $46, $49, $4c, $45, $20, $4c, $4f, $41, $44,   0, $46, $49    ; 8bac: 46 49 4c... ...
    dfb $4c, $45, $20, $53, $41, $56, $45,   0, $2d, $2d, $2d, $2d    ; 8bb8: 4c 45 20... ...
    dfb $2d, $2d, $2d, $2d, $2d,   0, $4c, $6f, $61, $64,   0, $53    ; 8bc4: 2d 2d 2d... ...
    dfb $61, $76, $65,   0, $77, $6f, $72, $6c, $64, $20, $64, $61    ; 8bd0: 61 76 65... ...
    dfb $74, $61,   0, $50, $6c, $65, $61, $73, $65, $20, $65, $6e    ; 8bdc: 74 61 00... ...
    dfb $74, $65, $72, $20, $61, $20, $66, $69, $6c, $65, $20, $6e    ; 8be8: 74 65 72... ...
    dfb $61, $6d, $65,   0, $53, $55, $43, $43, $45, $53, $53, $2e    ; 8bf4: 61 6d 65... ...
    dfb   0, $54, $68, $65,   0, $46, $61, $69, $6c, $65, $64, $2e    ; 8c00: 00 54 68... ...
    dfb $20, $20, $45, $72, $72, $6f, $72, $20, $43, $6f, $64, $65    ; 8c0c: 20 20 45... ...
    dfb   0                                                           ; 8c18: 00          .
; $8c19 referenced 1 time by $85c7
l8c19
    dfb $50, $45, $4e, $53, $43, $4f, $52, $45, $53, 0                ; 8c19: 50 45 4e... ...
data_buffer
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c23: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c2f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c3b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c47: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c53: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c5f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c6b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c77: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c83: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c8f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8c9b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8ca7: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8cb3: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8cbf: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8ccb: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8cd7: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $ab,   8,   0, $ab,   8,   0    ; 8ce3: af 08 00... /..
    dfb $a7,   8,   0, $9f,   8,   0, $97,   8,   0, $8f,   8,   0    ; 8cef: a7 08 00... '..
    dfb $83,   8,   0, $77,   8,   0, $6f,   8,   0, $67,   8,   0    ; 8cfb: 83 08 00... ...
    dfb $5b,   8,   0, $47,   8,   0, $3f,   8,   0, $2f,   8,   0    ; 8d07: 5b 08 00... ...
    dfb $33,   8,   0, $33,   8,   0, $3b,   8,   0, $3f,   8,   0    ; 8d13: 33 08 00... ...
    dfb $4b,   8,   0, $57,   8,   0, $57,   8,   0, $63,   8,   0    ; 8d1f: 4b 08 00... ...
    dfb $67,   8,   0, $73,   8,   0, $83,   8,   0, $93,   8,   0    ; 8d2b: 67 08 00... ...
    dfb $97,   8,   0, $97,   8,   1, $97,   8,   0, $97,   8,   0    ; 8d37: 97 08 00... ...
    dfb $9b,   8,   0, $9b,   8,   0, $9f,   8,   0, $a7,   8,   0    ; 8d43: 9b 08 00... ...
    dfb $a7,   8,   0, $a7,   8,   0, $a7,   8,   0, $a7,   8,   0    ; 8d4f: a7 08 00... '..
    dfb $ab,   8,   0, $ab,   8,   2, $ab,   8,   0, $ab,   8,   0    ; 8d5b: ab 08 00... +..
    dfb $ab,   8,   0, $ab,   8,   0, $ab,   8,   1, $ab,   8,   0    ; 8d67: ab 08 00... +..
    dfb $ab,   8,   0, $ab,   8,   0, $ab,   8,   0, $a7,   8,   0    ; 8d73: ab 08 00... +..
    dfb $a7,   8,   0, $a7,   8,   0, $a7,   8,   0, $a3,   8,   0    ; 8d7f: a7 08 00... '..
    dfb $a3,   8,   1, $a3,   8,   0, $a3,   8,   0, $a3,   8,   0    ; 8d8b: a3 08 01... #..
    dfb $a3,   8,   2, $a3,   8,   0, $a3,   8,   0, $a3,   8,   0    ; 8d97: a3 08 02... #..
    dfb $a3,   8,   0, $a3,   8,   1, $a3,   8,   0, $a3,   8,   0    ; 8da3: a3 08 00... #..
    dfb $a3,   8,   0, $97,   8,   0, $97,   8,   1, $97,   8,   0    ; 8daf: a3 08 00... #..
    dfb $97,   8,   0, $93,   8,   0, $97,   8,   0, $97,   8,   0    ; 8dbb: 97 08 00... ...
    dfb $97,   8,   0, $9b,   8,   0, $9b,   8,   0, $a3,   8,   0    ; 8dc7: 97 08 00... ...
    dfb $a3,   8,   1, $a3,   8,   0, $a3,   8,   0, $b3,   8,   0    ; 8dd3: a3 08 01... #..
    dfb $b3,   8,   2, $b3,   8,   0, $b3,   8,   0, $b3,   8,   0    ; 8ddf: b3 08 02... 3..
    dfb $b3,   8,   0, $a3,   8,   0, $97,   8,   0, $8b,   8,   0    ; 8deb: b3 08 00... 3..
    dfb $7b,   8,   0, $7b,   8,   1, $7b,   8,   0, $7b,   8,   0    ; 8df7: 7b 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   1, $7f,   8,   0, $7f,   8,   0    ; 8e03: 7f 08 00... ...
    dfb $93,   8,   0, $8f,   8,   0, $8f,   8,   0, $97,   8,   0    ; 8e0f: 93 08 00... ...
    dfb $97,   8,   0, $97,   8,   0, $97,   8,   0, $93,   8,   0    ; 8e1b: 97 08 00... ...
    dfb $8f,   8,   0, $87,   8,   0, $7f,   8,   0, $7f,   8,   2    ; 8e27: 8f 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   0, $7f,   8,   0, $8b,   8,   0    ; 8e33: 7f 08 00... ...
    dfb $8b,   8,   1, $8b,   8,   0, $8b,   8,   0, $8b,   8,   0    ; 8e3f: 8b 08 01... ...
    dfb $93,   8,   0, $93,   8,   2, $93,   8,   0, $93,   8,   0    ; 8e4b: 93 08 00... ...
    dfb $93,   8,   0, $9b,   8,   0, $9b,   8,   2, $9b,   8,   0    ; 8e57: 93 08 00... ...
    dfb $9b,   8,   0, $9b,   8,   0, $9b,   8,   0, $9b,   8,   1    ; 8e63: 9b 08 00... ...
    dfb $9b,   8,   0, $9b,   8,   0, $9b,   8,   0, $9b,   8,   0    ; 8e6f: 9b 08 00... ...
    dfb $97,   8,   0, $87,   8,   0, $87,   8,   1, $87,   8,   0    ; 8e7b: 97 08 00... ...
    dfb $87,   8,   0, $6f,   8,   0, $53,   8,   0, $53,   8,   1    ; 8e87: 87 08 00... ...
    dfb $53,   8,   0, $53,   8,   0, $af,   8,   0, $af,   8,   2    ; 8e93: 53 08 00... ...
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8e9f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; 8eab: af 08 00... /..
    dfb $af,   8,   0, $ab,   8,   0, $9f,   8,   0, $93,   8,   0    ; 8eb7: af 08 00... /..
    dfb $93,   8,   1, $93,   8,   0, $93,   8,   0, $93,   8,   0    ; 8ec3: 93 08 01... ...
    dfb $97,   8,   0, $8b,   8,   0, $8b,   8,   1, $8b,   8,   0    ; 8ecf: 97 08 00... ...
    dfb $8b,   8,   0, $8b,   8,   0, $83,   8,   0, $7f,   8,   0    ; 8edb: 8b 08 00... ...
    dfb $7f,   8,   2, $7f,   8,   0, $7f,   8,   0, $7f,   8,   0    ; 8ee7: 7f 08 02... ...
    dfb $77,   8,   0, $77,   8,   2, $77,   8,   0, $77,   8,   0    ; 8ef3: 77 08 00... ...
    dfb $77,   8,   0, $77,   8,   0, $6f,   8,   0, $6f,   8,   1    ; 8eff: 77 08 00... ...
    dfb $6f,   8,   0, $6f,   8,   0, $6f,   8,   0, $6f,   8,   1    ; 8f0b: 6f 08 00... ...
    dfb $6f,   8,   0, $6f,   8,   0, $6f,   8,   0, $6f,   8,   1    ; 8f17: 6f 08 00... ...
    dfb $6f,   8,   0, $6f,   8,   0, $6f,   8,   0, $6f,   8,   1    ; 8f23: 6f 08 00... ...
    dfb $6f,   8,   0, $6f,   8,   0, $6f,   8,   0, $73,   8,   0    ; 8f2f: 6f 08 00... ...
    dfb $77,   8,   0, $7b,   8,   0, $7f,   8,   0, $7b,   8,   0    ; 8f3b: 77 08 00... ...
    dfb $7f,   8,   0, $83,   8,   0, $83,   8,   2, $83,   8,   0    ; 8f47: 7f 08 00... ...
    dfb $83,   8,   0, $83,   8,   0, $83,   8,   0, $83,   8,   0    ; 8f53: 83 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   1, $7f,   8,   0, $7f,   8,   0    ; 8f5f: 7f 08 00... ...
    dfb $7f,   8,   0, $7b,   8,   0, $7b,   8,   0, $77,   8,   0    ; 8f6b: 7f 08 00... ...
    dfb $73,   8,   0, $73,   8,   1, $73,   8,   0, $73,   8,   0    ; 8f77: 73 08 00... ...
    dfb $6b,   8,   0, $6b,   8,   0, $67,   8,   0, $67,   8,   0    ; 8f83: 6b 08 00... ...
    dfb $5f,   8,   0, $5f,   8,   0, $5f,   8,   0, $67,   8,   0    ; 8f8f: 5f 08 00... ...
    dfb $67,   8,   0, $6f,   8,   0, $6f,   8,   0, $6f,   8,   0    ; 8f9b: 67 08 00... ...
    dfb $6f,   8,   0, $6f,   8,   0, $77,   8,   0, $77,   8,   2    ; 8fa7: 6f 08 00... ...
    dfb $77,   8,   0, $77,   8,   0, $77,   8,   0, $7b,   8,   0    ; 8fb3: 77 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   0, $7f,   8,   1, $7f,   8,   0    ; 8fbf: 7f 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   0, $7f,   8,   0, $7f,   8,   0    ; 8fcb: 7f 08 00... ...
    dfb $8f,   8,   0, $8f,   8,   0, $87,   8,   0, $87,   8,   1    ; 8fd7: 8f 08 00... ...
    dfb $87,   8,   0, $87,   8,   0, $93,   8,   0, $a3,   8,   0    ; 8fe3: 87 08 00... ...
    dfb $af,   8,   0, $af,   8,   0, $b3,   8,   0, $b3,   8,   2    ; 8fef: af 08 00... /..
    dfb $b3,   8,   0, $b3,   8,   0, $b3,   8,   0, $b3,   8,   0    ; 8ffb: b3 08 00... 3..
    dfb $b3,   8,   0, $b3,   8,   0, $b3,   8,   0, $b3,   8,   0    ; 9007: b3 08 00... 3..
    dfb $b3,   8,   1, $b3,   8,   0, $b3,   8,   0, $b3,   8,   0    ; 9013: b3 08 01... 3..
    dfb $a3,   8,   0, $a3,   8,   0, $a3,   8,   0, $93,   8,   0    ; 901f: a3 08 00... #..
    dfb $93,   8,   0, $83,   8,   0, $83,   8,   2, $83,   8,   0    ; 902b: 93 08 00... ...
    dfb $83,   8,   0, $83,   8,   0, $87,   8,   0, $87,   8,   1    ; 9037: 83 08 00... ...
    dfb $87,   8,   0, $87,   8,   0, $87,   8,   0, $8b,   8,   0    ; 9043: 87 08 00... ...
    dfb $8b,   8,   0, $8b,   8,   1, $8b,   8,   0, $8b,   8,   0    ; 904f: 8b 08 00... ...
    dfb $8b,   8,   0, $87,   8,   0, $7f,   8,   0, $7b,   8,   0    ; 905b: 8b 08 00... ...
    dfb $77,   8,   0, $77,   8,   0, $6f,   8,   0, $63,   8,   0    ; 9067: 77 08 00... ...
    dfb $5f,   8,   0, $63,   8,   0, $63,   8,   0, $67,   8,   0    ; 9073: 5f 08 00... ...
    dfb $6b,   8,   0, $6f,   8,   0, $6b,   8,   0, $67,   8,   0    ; 907f: 6b 08 00... ...
    dfb $63,   8,   0, $5f,   8,   0, $5f,   8,   0, $5f,   8,   1    ; 908b: 63 08 00... ...
    dfb $5f,   8,   0, $5f,   8,   0, $5f,   8,   0, $5f,   8,   0    ; 9097: 5f 08 00... ...
    dfb $5f,   8,   0, $5f,   8,   0, $57,   8,   0, $4b,   8,   0    ; 90a3: 5f 08 00... ...
    dfb $4b,   8,   1, $4b,   8,   0, $4b,   8,   0, $4b,   8,   0    ; 90af: 4b 08 01... ...
    dfb $4b,   8,   0, $4b,   8,   2, $4b,   8,   0, $4b,   8,   0    ; 90bb: 4b 08 00... ...
    dfb $4b,   8,   0, $4b,   8,   0, $4f,   8,   0, $4f,   8,   0    ; 90c7: 4b 08 00... ...
    dfb $53,   8,   0, $53,   8,   0, $57,   8,   0, $4f,   8,   0    ; 90d3: 53 08 00... ...
    dfb $4f,   8,   0, $4b,   8,   0, $47,   8,   0, $43,   8,   0    ; 90df: 4f 08 00... ...
    dfb $47,   8,   0, $4b,   8,   0, $47,   8,   0, $43,   8,   0    ; 90eb: 47 08 00... ...
    dfb $3f,   8,   0, $33,   8,   0, $2f,   8,   0, $2f,   8,   0    ; 90f7: 3f 08 00... ...
    dfb $2b,   8,   0, $23,   8,   0, $1b,   8,   0, $1b,   8,   0    ; 9103: 2b 08 00... ...
    dfb $1b,   8,   0, $1b,   8,   0, $1f,   8,   0, $1f,   8,   0    ; 910f: 1b 08 00... ...
    dfb $1f,   8,   1, $1f,   8,   0, $1f,   8,   0, $1f,   8,   0    ; 911b: 1f 08 01... ...
    dfb $1f,   8,   2, $1f,   8,   0, $1f,   8,   0, $1f,   8,   0    ; 9127: 1f 08 02... ...
    dfb $1f,   8,   0, $23,   8,   0, $27,   8,   0, $2f,   8,   0    ; 9133: 1f 08 00... ...
    dfb $33,   8,   0, $37,   8,   0, $3b,   8,   0, $3f,   8,   0    ; 913f: 33 08 00... ...
    dfb $43,   8,   0, $47,   8,   0, $4b,   8,   0, $4b,   8,   1    ; 914b: 43 08 00... ...
    dfb $4b,   8,   0, $4b,   8,   0, $4b,   8,   0, $4f,   8,   0    ; 9157: 4b 08 00... ...
    dfb $53,   8,   0, $57,   8,   0, $57,   8,   0, $57,   8,   0    ; 9163: 53 08 00... ...
    dfb $5b,   8,   0, $5f,   8,   0, $63,   8,   0, $67,   8,   0    ; 916f: 5b 08 00... ...
    dfb $63,   8,   0, $5f,   8,   0, $5f,   8,   0, $5b,   8,   0    ; 917b: 63 08 00... ...
    dfb $5b,   8,   0, $5f,   8,   0, $63,   8,   0, $67,   8,   0    ; 9187: 5b 08 00... ...
    dfb $63,   8,   0, $67,   8,   0, $6b,   8,   0, $73,   8,   0    ; 9193: 63 08 00... ...
    dfb $73,   8,   2, $73,   8,   0, $73,   8,   0, $73,   8,   0    ; 919f: 73 08 02... ...
    dfb $77,   8,   0, $7b,   8,   0, $7f,   8,   0, $7f,   8,   0    ; 91ab: 77 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   0, $7f,   8,   0, $7f,   8,   0    ; 91b7: 7f 08 00... ...
    dfb $83,   8,   0, $87,   8,   0, $87,   8,   0, $83,   8,   0    ; 91c3: 83 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   0, $7b,   8,   0, $77,   8,   0    ; 91cf: 7f 08 00... ...
    dfb $73,   8,   0, $73,   8,   0, $77,   8,   0, $77,   8,   0    ; 91db: 73 08 00... ...
    dfb $7b,   8,   0, $7b,   8,   0, $6b,   8,   0, $6b,   8,   1    ; 91e7: 7b 08 00... ...
    dfb $6b,   8,   0, $6b,   8,   0, $63,   8,   0, $5f,   8,   0    ; 91f3: 6b 08 00... ...
    dfb $5b,   8,   0, $57,   8,   0, $5b,   8,   0, $5f,   8,   0    ; 91ff: 5b 08 00... ...
    dfb $5f,   8,   0, $5b,   8,   0, $5b,   8,   2, $5b,   8,   0    ; 920b: 5f 08 00... ...
    dfb $5b,   8,   0, $5b,   8,   0, $5b,   8,   0, $5b,   8,   0    ; 9217: 5b 08 00... ...
    dfb $57,   8,   0, $53,   8,   0, $4f,   8,   0, $4b,   8,   0    ; 9223: 57 08 00... ...
    dfb $4b,   8,   0, $4b,   8,   2, $4b,   8,   0, $4b,   8,   0    ; 922f: 4b 08 00... ...
    dfb $4b,   8,   0, $4b,   8,   0, $4b,   8,   0, $47,   8,   0    ; 923b: 4b 08 00... ...
    dfb $43,   8,   0, $3f,   8,   0, $3f,   8,   2, $3f,   8,   0    ; 9247: 43 08 00... ...
    dfb $3f,   8, $40, $3f,   8,   0, $43,   8,   0, $47,   8,   0    ; 9253: 3f 08 40... ...
    dfb $4b,   8,   0, $4b,   8,   2, $4b,   8,   0, $4b,   8,   0    ; 925f: 4b 08 00... ...
    dfb $4b,   8,   0, $4f,   8,   0, $53,   8,   0, $57,   8,   0    ; 926b: 4b 08 00... ...
    dfb $57,   8,   2, $57,   8,   0, $57,   8,   0, $57,   8,   0    ; 9277: 57 08 02... ...
    dfb $5b,   8,   0, $5f,   8,   0, $5f,   8,   2, $5f,   8,   0    ; 9283: 5b 08 00... ...
    dfb $5f,   8,   0, $5f,   8,   0, $5f,   8,   0, $5b,   8,   0    ; 928f: 5f 08 00... ...
    dfb $5b,   8,   0, $53,   8,   0, $53,   8,   1, $53,   8,   0    ; 929b: 5b 08 00... ...
    dfb $53,   8,   0, $4f,   8,   0, $4b,   8,   0, $4b,   8,   1    ; 92a7: 53 08 00... ...
    dfb $4b,   8,   0, $4b,   8,   0, $43,   8,   0, $43,   8,   0    ; 92b3: 4b 08 00... ...
    dfb $43,   8,   0, $43,   8,   0, $33,   8,   0, $33,   8,   1    ; 92bf: 43 08 00... ...
    dfb $33,   8,   0, $33,   8,   0, $33,   8,   0, $47,   8,   0    ; 92cb: 33 08 00... ...
    dfb $53,   8,   0, $57,   8,   0, $63,   8,   0, $67,   8,   0    ; 92d7: 53 08 00... ...
    dfb $73,   8,   0, $77,   8,   0, $8b,   8,   0, $93, $0c,   0    ; 92e3: 73 08 00... ...
    dfb $9f, $14,   0, $9f, $18,   1, $9f, $1c,   0, $9f, $1c,   0    ; 92ef: 9f 14 00... ...
    dfb $9f, $1c,   2, $9f, $20,   0, $9f, $24,   0, $9f, $24,   0    ; 92fb: 9f 1c 02... ...
    dfb $a7, $28,   0, $a7, $28,   2, $a7, $28,   0, $a7, $2c,   0    ; 9307: a7 28 00... '..
    dfb $a7, $30,   0, $ab, $30,   0, $ab, $34,   0, $a7, $34,   0    ; 9313: a7 30 00... '..
    dfb $93, $38,   0, $93, $3c,   1, $93, $3c,   0, $93, $3c,   0    ; 931f: 93 38 00... ...
    dfb $8f, $38,   0, $8b, $34,   0, $8b, $34,   2, $8b, $30,   0    ; 932b: 8f 38 00... ...
    dfb $8b, $34,   0, $8b, $30,   0, $97, $2c,   0, $97, $28,   2    ; 9337: 8b 34 00... ...
    dfb $97, $2c,   0, $97, $28,   0, $97, $24,   0, $9b, $20,   0    ; 9343: 97 2c 00... ...
    dfb $97, $24,   0, $8f, $28,   0, $8f, $2c,   1, $8f, $2c,   0    ; 934f: 97 24 00... ...
    dfb $8f, $28,   0, $7f, $24,   0, $7f, $20,   1, $7f, $24,   0    ; 935b: 8f 28 00... ...
    dfb $7f, $24,   0, $83, $20,   0, $83, $1c,   0, $87, $18,   0    ; 9367: 7f 24 00... ...
    dfb $93, $1c,   0, $93, $20,   0, $9b, $24,   0, $9b, $20,   0    ; 9373: 93 1c 00... ...
    dfb $93, $24,   0, $93, $18,   1, $93, $18,   0, $93, $18,   0    ; 937f: 93 24 00... ...
    dfb $8f, $1c,   0, $8f, $20,   1, $8f, $24,   0, $8f, $28,   0    ; 938b: 8f 1c 00... ...
    dfb $93, $2c,   0, $93, $30,   1, $93, $2c,   0, $93, $28,   0    ; 9397: 93 2c 00... ...
    dfb $9f, $2c,   0, $a3, $38,   0, $a3, $3c,   0, $9f, $40,   0    ; 93a3: 9f 2c 00... ...
    dfb $9f, $3c,   0, $9b, $38,   0, $9b, $34,   0, $93, $38,   0    ; 93af: 9f 3c 00... ...
    dfb $93, $38,   1, $93, $38,   0, $93, $34,   0, $97, $30,   0    ; 93bb: 93 38 01... ...
    dfb $97, $2c,   0, $9b, $2c,   0, $9b, $2c,   0, $9f, $28,   0    ; 93c7: 97 2c 00... ...
    dfb $a3, $24,   0, $a3, $20,   2, $a3, $1c,   0, $a3, $18,   0    ; 93d3: a3 24 00... #..
    dfb $a3, $14,   0, $a7, $18,   0, $ab, $1c,   0, $ab, $20,   1    ; 93df: a3 14 00... #..
    dfb $ab, $24,   0, $ab, $2c,   0, $a7, $28,   0, $a7, $28,   0    ; 93eb: ab 24 00... +..
    dfb $a3, $28,   0, $a3, $28,   0, $9f, $24,   0, $97, $20,   0    ; 93f7: a3 28 00... #..
    dfb $8f, $1c,   0, $8f, $1c,   2, $8f, $20,   0, $8f, $20,   0    ; 9403: 8f 1c 00... ...
    dfb $8f, $24,   0, $93, $24,   0, $93, $20,   2, $93, $20,   0    ; 940f: 8f 24 00... ...
    dfb $93, $24,   0, $93, $20,   0, $a3, $20,   0, $a7, $20,   0    ; 941b: 93 24 00... ...
    dfb $a7, $24,   0, $ab, $28,   0, $ab, $2c,   0, $af, $30,   0    ; 9427: a7 24 00... '..
    dfb $b3, $34,   0, $b3, $38,   2, $b3, $3c,   0, $b3, $3c,   0    ; 9433: b3 34 00... 3..
    dfb $b3, $4c,   0, $af, $4c,   0, $af, $4c,   0, $af, $48,   0    ; 943f: b3 4c 00... 3..
    dfb $ab, $48,   0, $ab, $44,   0, $a7, $44,   0, $a7, $48,   2    ; 944b: ab 48 00... +..
    dfb $a7, $44,   0, $a7, $40,   0, $a7, $3c,   0, $a3, $3c,   0    ; 9457: a7 44 00... '..
    dfb $a7, $40,   0, $a7, $40,   1, $a7, $3c,   0, $a7, $38,   0    ; 9463: a7 40 00... '..
    dfb $93, $34,   0, $93, $34,   1, $93, $34,   0, $93, $30,   0    ; 946f: 93 34 00... ...
    dfb $8f, $2c,   0, $8f, $28,   0, $8f, $28,   1, $8f, $2c,   0    ; 947b: 8f 2c 00... ...
    dfb $8f, $28,   0, $8b, $24,   0, $8b, $28,   2, $8b, $2c,   0    ; 9487: 8f 28 00... ...
    dfb $8b, $30,   0, $8b, $30,   0, $93, $2c,   0, $93, $28,   1    ; 9493: 8b 30 00... ...
    dfb $93, $2c,   0, $93, $30,   0, $9f, $34,   0, $a3, $38,   0    ; 949f: 93 2c 00... ...
    dfb $a3, $3c,   0, $a7, $38,   0, $a3, $38,   0, $a3, $38,   0    ; 94ab: a3 3c 00... #..
    dfb $9f, $34,   0, $93, $34,   0, $a3, $30,   0, $a3, $2c,   0    ; 94b7: 9f 34 00... ...
    dfb $9b, $2c,   0, $8f, $28,   0, $8f, $28,   1, $8f, $28,   0    ; 94c3: 9b 2c 00... ...
    dfb $8f, $2c,   0, $8f, $30,   0, $9f, $30,   0, $ab, $2c,   0    ; 94cf: 8f 2c 00... ...
    dfb $ab, $30,   0, $a7, $34,   0, $a7, $30,   1, $a7, $2c,   0    ; 94db: ab 30 00... +..
    dfb $a7, $2c,   0, $97, $28,   0, $97, $24,   2, $97, $24,   0    ; 94e7: a7 2c 00... '..
    dfb $97, $20,   0, $97, $24,   0, $ab, $20,   0, $af, $1c,   0    ; 94f3: 97 20 00... ...
    dfb $af, $18,   1, $af, $14,   0, $af, $10,   0, $ab, $14,   0    ; 94ff: af 18 01... /..
    dfb $ab, $14,   0, $a7, $18,   0, $a7, $14,   1, $a7, $10,   0    ; 950b: ab 14 00... +..
    dfb $a7, $14,   0, $77, $10,   0, $77, $14,   2, $77, $18,   0    ; 9517: a7 14 00... '..
    dfb $77, $1c,   0, $77, $1c,   0, $7f, $20,   0, $7f, $20,   0    ; 9523: 77 1c 00... ...
    dfb $8f, $20,   0, $9f, $24,   0, $9f, $28,   1, $9f, $28,   0    ; 952f: 8f 20 00... ...
    dfb $9f, $28,   0, $a3, $2c,   0, $a3, $30,   0, $9f, $30,   0    ; 953b: 9f 28 00... ...
    dfb $9f, $34,   0, $9b, $34,   0, $97, $30,   0, $9b, $30,   0    ; 9547: 9f 34 00... ...
    dfb $9b, $34,   1, $9b, $30,   0, $9b, $30,   0, $9f, $2c,   0    ; 9553: 9b 34 01... ...
    dfb $a3, $28,   0, $a3, $24,   0, $9f, $28,   0, $9f, $28,   0    ; 955f: a3 28 00... #..
    dfb $9b, $24,   0, $9b, $20,   0, $97, $20,   0, $97, $24,   2    ; 956b: 9b 24 00... ...
    dfb $97, $24,   0, $97, $28,   0, $97, $24,   0, $9f, $28,   0    ; 9577: 97 24 00... ...
    dfb $a3, $24,   0, $ab, $24,   0, $af, $24,   0, $af, $20,   0    ; 9583: a3 24 00... #..
    dfb $ab, $1c,   0, $ab, $18,   0, $9b, $0c,   0, $9b, $0c,   1    ; 958f: ab 1c 00... +..
    dfb $9b, $0c,   0, $9b, $10,   0, $9b, $10,   0, $97, $14,   0    ; 959b: 9b 0c 00... ...
    dfb $8b, $14,   0, $8b, $18,   1, $8b, $18,   0, $8b, $14,   0    ; 95a7: 8b 14 00... ...
    dfb $8f, $14,   0, $93, $18,   0, $97, $1c,   0, $9b, $1c,   0    ; 95b3: 8f 14 00... ...
    dfb $9f, $20,   0, $a3, $20,   0, $b3, $24,   0, $b3, $24,   1    ; 95bf: 9f 20 00... ...
    dfb $b3, $24,   0, $b3, $2c,   0, $af, $30,   0, $b3, $30,   0    ; 95cb: b3 24 00... 3..
    dfb $b3, $2c,   0, $ab, $28,   0, $ab, $24,   2, $ab, $20,   0    ; 95d7: b3 2c 00... 3..
    dfb $ab, $24,   0, $ab, $28,   0, $af, $24,   0, $b3, $24,   0    ; 95e3: ab 24 00... +..
    dfb $b3, $28,   1, $b3, $2c,   0, $b3, $34,   0, $af, $38,   0    ; 95ef: b3 28 01... 3..
    dfb $ab, $3c,   0, $ab, $40,   0, $b3, $3c,   0, $b3, $38,   1    ; 95fb: ab 3c 00... +..
    dfb $b3, $3c,   0, $b3, $3c,   0, $af, $40,   0, $a7, $44,   0    ; 9607: b3 3c 00... 3..
    dfb $a7, $48,   1, $a7, $48,   0, $a7, $54,   0, $9f, $54,   0    ; 9613: a7 48 01... '..
    dfb $9f, $58,   2, $9f, $5c,   0, $9f, $5c,   0, $9f, $5c,   0    ; 961f: 9f 58 02... ...
    dfb $a3, $58,   0, $a7, $58,   0, $ab, $5c,   0, $ab, $5c,   0    ; 962b: a3 58 00... #..
    dfb $a7, $58,   0, $a7, $54,   0, $a3, $58,   0, $9f, $5c,   0    ; 9637: a7 58 00... '..
    dfb $9f, $5c,   0, $a3, $60,   0, $a7, $64,   0, $a7, $68,   1    ; 9643: 9f 5c 00... ...
    dfb $a7, $6c,   0, $a7, $70,   0, $b3, $70,   0, $b3, $6c,   1    ; 964f: a7 6c 00... '..
    dfb $b3, $68,   0, $b3, $68,   0, $af, $68,   0, $af, $64,   0    ; 965b: b3 68 00... 3..
    dfb $ab, $60,   0, $ab, $60,   0, $af, $5c,   0, $b3, $60,   0    ; 9667: ab 60 00... +..
    dfb $b3, $5c,   0, $af, $58,   0, $ab, $54,   0, $ab, $54,   2    ; 9673: b3 5c 00... 3..
    dfb $ab, $58,   0, $ab, $58,   0, $ab, $54,   0, $a7, $50,   0    ; 967f: ab 58 00... +..
    dfb $a7, $50,   0, $a7, $4c,   0, $a3, $48,   0, $9f, $44,   0    ; 968b: a7 50 00... '..
    dfb $9f, $44,   1, $9f, $44,   0, $9f, $44,   0, $a3, $40,   0    ; 9697: 9f 44 01... ...
    dfb $a7, $3c,   0, $a7, $3c,   0, $9f, $38,   0, $9f, $28,   1    ; 96a3: a7 3c 00... '..
    dfb $9f, $28,   0, $9f, $24,   0, $a3, $28,   0, $a7, $2c,   0    ; 96af: 9f 28 00... ...
    dfb $ab, $30,   0, $af, $30,   0, $b3, $2c,   0, $af, $28,   0    ; 96bb: ab 30 00... +..
    dfb $af, $28,   1, $af, $24,   0, $af, $24,   0, $b3, $24,   0    ; 96c7: af 28 01... /..
    dfb $b3, $28,   2, $b3, $2c,   0, $b3, $30,   0, $b3, $34,   0    ; 96d3: b3 28 02... 3..
    dfb $b3, $34,   0, $af, $30,   0, $af, $30,   0, $ab, $2c,   0    ; 96df: b3 34 00... 3..
    dfb $ab, $28,   0, $ab, $24,   0, $a3, $28,   0, $a3, $34,   1    ; 96eb: ab 28 00... +..
    dfb $a3, $38,   0, $a3, $38,   0, $a3, $44,   0, $a7, $48,   0    ; 96f7: a3 38 00... #..
    dfb $a7, $4c,   0, $ab, $48,   0, $af, $44,   0, $ab, $44,   0    ; 9703: a7 4c 00... '..
    dfb $a7, $48,   0, $a7, $4c,   0, $9f, $50,   0, $9f, $4c,   1    ; 970f: a7 48 00... '..
    dfb $9f, $48,   0, $9f, $44,   0, $a3, $40,   0, $a7, $3c,   0    ; 971b: 9f 48 00... ...
    dfb $b3, $38,   0, $b3, $38,   0, $af, $3c,   0, $ab, $38,   0    ; 9727: b3 38 00... 3..
    dfb $b3, $34,   0, $b3, $30,   1, $b3, $2c,   0, $b3, $28,   0    ; 9733: b3 34 00... 3..
    dfb $af, $24,   0, $af, $28,   0, $ab, $28,   0, $ab, $2c,   2    ; 973f: af 24 00... /..
    dfb $ab, $28,   0, $ab, $2c,   0, $ab, $30,   0, $af, $38,   0    ; 974b: ab 28 00... +..
    dfb $b3, $34,   0, $b3, $30,   1, $b3, $24,   0, $b3, $1c,   0    ; 9757: b3 34 00... 3..
    dfb $af, $18,   0, $ab, $1c,   0, $a7, $20,   0, $a3, $24,   0    ; 9763: af 18 00... /..
    dfb $a3, $24,   2, $a3, $20,   0, $a3, $20,   0, $a3, $20,   0    ; 976f: a3 24 02... #..
    dfb $9b, $24,   0, $9b, $24,   1, $9b, $24,   0, $9b, $24,   0    ; 977b: 9b 24 00... ...
    dfb $a3, $28,   0, $a7, $28,   0, $a3, $2c,   0, $9f, $30,   0    ; 9787: a3 28 00... #..
    dfb $9b, $30,   0, $93, $34,   0, $93, $34,   2, $93, $34,   0    ; 9793: 9b 30 00... ...
    dfb $93, $38,   0, $93, $38,   0, $a3, $3c,   0, $a7, $40,   0    ; 979f: 93 38 00... ...
    dfb $ab, $40,   0, $b3, $40,   0, $af, $44,   0, $ab, $44,   0    ; 97ab: ab 40 00... +..
    dfb $ab, $40,   0, $a7, $40,   0, $a7, $3c,   0, $ab, $3c,   0    ; 97b7: ab 40 00... +..
    dfb $af, $38,   0, $ab, $3c,   0, $9f, $3c,   0, $9f, $38,   1    ; 97c3: af 38 00... /..
    dfb $9f, $34,   0, $9f, $30,   0, $93, $30,   0, $93, $30,   1    ; 97cf: 9f 34 00... ...
    dfb $93, $2c,   0, $93, $2c,   0, $9f, $28,   0, $a7, $24,   0    ; 97db: 93 2c 00... ...
    dfb $ab, $24,   0, $a7, $24,   0, $a3, $28,   0, $9f, $28,   0    ; 97e7: ab 24 00... +..
    dfb $93, $2c,   0, $8f, $30,   0, $8b, $30,   0, $87, $30,   0    ; 97f3: 93 2c 00... ...
    dfb $83, $2c,   0, $73, $2c,   0, $73, $28,   2, $73, $28,   0    ; 97ff: 83 2c 00... ...
    dfb $73, $24,   0, $73, $20,   0, $77, $20,   0, $73, $1c,   0    ; 980b: 73 24 00... ...
    dfb $73, $20,   2, $73, $24,   0, $73, $24,   0, $73, $28,   0    ; 9817: 73 20 02... ...
    dfb $7f, $28,   0, $83, $2c,   0, $87, $2c,   0, $8b, $30,   0    ; 9823: 7f 28 00... ...
    dfb $8f, $30,   0, $8b, $34,   0, $87, $34,   0, $83, $34,   0    ; 982f: 8f 30 00... ...
    dfb $7f, $38,   0, $7f, $3c,   2, $7f, $40,   0, $7f, $3c,   0    ; 983b: 7f 38 00... ...
    dfb $7f, $38,   0, $77, $38,   0, $6f, $3c,   0, $6f, $3c,   1    ; 9847: 7f 38 00... ...
    dfb $6f, $40, $40, $6f, $44,   0, $6b, $40,   0, $6f, $40,   0    ; 9853: 6f 40 40... ...
    dfb $73, $3c,   0, $77, $3c,   0, $7b, $38,   0, $7f, $34,   0    ; 985f: 73 3c 00... ...
    dfb $83, $30,   0, $87, $2c,   0, $97, $2c,   0, $97, $30,   1    ; 986b: 83 30 00... ...
    dfb $97, $34,   0, $97, $38,   0, $9b, $38,   0, $9f, $3c,   0    ; 9877: 97 34 00... ...
    dfb $9f, $40,   0, $a3, $44,   0, $a3, $44,   0, $a7, $48,   0    ; 9883: 9f 40 00... ...
    dfb $ab, $48,   0, $ab, $4c,   1, $ab, $4c,   0, $ab, $4c,   0    ; 988f: ab 48 00... +..
    dfb $a7, $48,   0, $a7, $48,   0, $a3, $48,   0, $a7, $48,   0    ; 989b: a7 48 00... '..
    dfb $a7, $44,   0, $ab, $40,   0, $af, $40,   0, $b3, $44,   0    ; 98a7: a7 44 00... '..
    dfb $b3, $44,   1, $b3, $48,   0, $b3, $4c,   0, $b3, $34,   0    ; 98b3: b3 44 01... 3..
    dfb $b3, $34,   1, $b3, $34,   0, $b3, $34,   0, $af, $34,   0    ; 98bf: b3 34 01... 3..
    dfb $b3, $34,   0, $af, $34,   0, $ab, $34,   0, $a7, $34,   0    ; 98cb: b3 34 00... 3..
    dfb $a7, $34,   2, $a7, $34,   0, $a7, $34,   0, $a7, $34,   0    ; 98d7: a7 34 02... '..
    dfb $b3, $34,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 98e3: b3 34 00... 3..
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 98ef: 6b 0c 00... ...
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 98fb: 6b 0c 00... ...
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 9907: 6b 0c 00... ...
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $a7, $0c,   0    ; 9913: 6b 0c 00... ...
    dfb $a7, $0c,   1, $a7, $0c,   0, $a7, $0c,   0, $a7, $0c,   0    ; 991f: a7 0c 01... '..
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 992b: 6b 0c 00... ...
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 9937: 6b 0c 00... ...
    dfb $b3, $0c,   0, $b3, $0c,   1, $b3, $0c,   0, $b3, $0c,   0    ; 9943: b3 0c 00... 3..
    dfb $b3, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 994f: b3 0c 00... 3..
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 995b: 6b 0c 00... ...
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $83, $0c,   0    ; 9967: 6b 0c 00... ...
    dfb $83, $0c,   1, $83, $0c,   0, $83, $0c,   0, $83, $0c,   0    ; 9973: 83 0c 01... ...
    dfb $57, $0c,   0, $57, $0c,   0, $57, $0c,   0, $57, $0c,   0    ; 997f: 57 0c 00... ...
    dfb $57, $0c,   0, $57, $0c,   0, $b3, $0c,   0, $b3, $0c,   1    ; 998b: 57 0c 00... ...
    dfb $b3, $0c,   0, $b3, $0c,   0, $b3, $0c,   0, $6b, $0c,   0    ; 9997: b3 0c 00... 3..
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0    ; 99a3: 6b 0c 00... ...
    dfb $6b, $0c,   0, $6b, $0c,   0, $6b, $0c,   0, $b3, $0c,   0    ; 99af: 6b 0c 00... ...
    dfb $b3, $0c,   0, $b3, $0c,   1, $b3, $0c,   0, $b3, $0c,   0    ; 99bb: b3 0c 00... 3..
    dfb $b3, $0c,   0, $b3, $0c,   0, $87, $0c,   0, $87, $0c,   0    ; 99c7: b3 0c 00... 3..
    dfb $87, $0c,   0, $87, $60,   0, $87, $60,   0, $87, $60,   0    ; 99d3: 87 0c 00... ...
    dfb $87, $60,   0, $87, $60,   0, $87, $60,   0, $87, $60,   0    ; 99df: 87 60 00... ...
    dfb $b3, $60,   0, $b3, $60,   1, $b3, $60,   0, $b3, $60,   0    ; 99eb: b3 60 00... 3..
    dfb $b3, $60,   0, $87, $60,   0, $87, $60,   0, $87, $60,   0    ; 99f7: b3 60 00... 3..
    dfb $87, $60,   0, $87, $60,   0, $b3, $60,   0, $b3, $60,   1    ; 9a03: 87 60 00... ...
    dfb $b3, $60,   0, $b3, $60,   0, $b3, $60,   0, $87, $60,   0    ; 9a0f: b3 60 00... 3..
    dfb $87, $60,   0, $87, $60,   0, $87, $60,   0, $87, $60,   0    ; 9a1b: 87 60 00... ...
    dfb $87, $60,   0, $b3, $60,   0, $b3, $60,   1, $b3, $60,   0    ; 9a27: 87 60 00... ...
    dfb $b3, $60,   0, $b3, $60,   0, $87, $60,   0, $87, $60,   0    ; 9a33: b3 60 00... 3..
    dfb $87, $60,   0, $87, $60,   0, $87, $60,   0, $87, $60,   0    ; 9a3f: 87 60 00... ...
    dfb $b3, $60,   0, $b3, $60,   1, $b3, $60,   0, $b3, $60,   0    ; 9a4b: b3 60 00... 3..
    dfb $b3, $60,   0, $7b, $60,   0, $7b, $60,   0, $7b, $60,   0    ; 9a57: b3 60 00... 3..
    dfb $7b, $60,   0, $7b, $60,   0, $7b, $60,   0, $7b, $60,   0    ; 9a63: 7b 60 00... ...
    dfb $7b, $60,   0, $7b, $60,   0, $7b, $60,   0, $7b, $60,   0    ; 9a6f: 7b 60 00... ...
    dfb $7b, $60,   0, $7b, $60,   0, $7b, $60,   0, $7b, $60,   0    ; 9a7b: 7b 60 00... ...
    dfb $7b, $60,   0, $7b, $60,   0, $7b, $60,   0, $7b, $60,   0    ; 9a87: 7b 60 00... ...
    dfb $7b, $60,   0, $7b, $60,   0, $7b, $60,   0, $7b, $60,   0    ; 9a93: 7b 60 00... ...
    dfb $7b, $60,   0, $7b, $60,   0, $7b, $60,   0, $b3, $24,   0    ; 9a9f: 7b 60 00... ...
    dfb $b3, $24,   0, $b3, $24,   1, $b3, $24,   0, $b3, $24,   0    ; 9aab: b3 24 00... 3..
    dfb $b3, $24,   0, $7b, $24,   0, $7b, $24,   0, $7b, $24,   0    ; 9ab7: b3 24 00... 3..
    dfb $7b, $24,   0, $7b, $24,   0, $3f, $24,   0, $3f, $24,   0    ; 9ac3: 7b 24 00... ...
    dfb $3f, $24,   0, $3f, $24,   0, $3f, $24,   0, $3f, $24,   0    ; 9acf: 3f 24 00... ...
    dfb $3f, $24,   0, $3f, $24,   0, $3f, $24,   0, $8b, $24,   0    ; 9adb: 3f 24 00... ...
    dfb $8b, $24,   0, $8b, $24,   1, $8b, $24,   0, $8b, $24,   0    ; 9ae7: 8b 24 00... ...
    dfb $8b, $24,   0, $3f, $24,   0, $3f, $24,   0, $3f, $24,   0    ; 9af3: 8b 24 00... ...
    dfb $3f, $24,   0, $3f, $24,   0, $3f, $24,   0, $3f, $24,   0    ; 9aff: 3f 24 00... ...
    dfb $b3, $24,   0, $b3, $24,   1, $b3, $24,   0, $b3, $24,   0    ; 9b0b: b3 24 00... 3..
    dfb $b3, $24,   0, $77, $24,   0, $77, $24,   0, $77, $24,   0    ; 9b17: b3 24 00... 3..
    dfb $77, $24,   0, $77, $24,   0, $b3, $24,   0, $b3, $24,   0    ; 9b23: 77 24 00... ...
    dfb $b3, $24,   0, $b3, $24,   0, $b3, $24,   0, $b3, $24,   0    ; 9b2f: b3 24 00... 3..
    dfb $b3, $24,   0, $b3, $24,   0, $b3, $24,   0, $b3, $24,   0    ; 9b3b: b3 24 00... 3..
    dfb $b3, $24,   0, $b3, $88,   0, $b3, $88,   0, $b3, $88,   0    ; 9b47: b3 24 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $88,   0, $b3, $88,   0    ; 9b53: b3 88 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $88,   0, $b3, $88,   0    ; 9b5f: b3 88 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $88,   0, $b3, $88,   0    ; 9b6b: b3 88 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $88,   0, $b3, $88,   0    ; 9b77: b3 88 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $88,   2, $b3, $88,   0    ; 9b83: b3 88 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $88,   0, $b3, $88,   0    ; 9b8f: b3 88 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $88,   0, $b3, $88,   0    ; 9b9b: b3 88 00... 3..
    dfb $b3, $88,   0, $b3, $88,   0, $b3, $48,   0, $b3, $48,   0    ; 9ba7: b3 88 00... 3..
    dfb $b3, $48,   0, $b3, $48,   0, $b3, $48,   0, $b3, $48,   0    ; 9bb3: b3 48 00... 3..
    dfb $b3, $48,   0, $b3, $48,   0, $b3, $48,   0, $b3, $48,   0    ; 9bbf: b3 48 00... 3..
    dfb $b3, $48,   0, $7b, $48,   0, $7b, $48,   0, $7b, $10,   0    ; 9bcb: b3 48 00... 3..
    dfb $7b, $10,   0, $7b, $10,   0, $7b, $10,   0, $7b, $10,   0    ; 9bd7: 7b 10 00... ...
    dfb $7b, $10,   0, $7b, $10,   0, $7b, $10,   0, $b3, $10,   0    ; 9be3: 7b 10 00... ...
    dfb $b3, $10,   1, $b3, $10,   0, $b3, $10,   0, $b3, $10,   0    ; 9bef: b3 10 01... 3..
    dfb $33, $10,   0, $33, $10,   0, $33, $10,   0, $33, $10,   0    ; 9bfb: 33 10 00... ...
    dfb $33, $10,   0, $33, $10,   0, $33, $10,   0, $33, $10,   0    ; 9c07: 33 10 00... ...
    dfb $33, $10,   0, $33, $10,   0, $33, $10,   0, $33, $10,   0    ; 9c13: 33 10 00... ...
    dfb $33, $10,   0, $33, $10,   0, $33, $10,   0, $33, $10,   0    ; 9c1f: 33 10 00... ...
    dfb $77, $10,   0, $77, $10,   0, $77, $10,   0, $77, $10,   0    ; 9c2b: 77 10 00... ...
    dfb $77, $10,   0, $93, $10,   0, $93, $10,   1, $93, $10,   0    ; 9c37: 77 10 00... ...
    dfb $93, $10,   0, $93, $10,   0, $77, $10,   0, $77, $10,   0    ; 9c43: 93 10 00... ...
    dfb $77, $10,   0, $77, $10,   0, $77, $10,   0, $77, $48,   0    ; 9c4f: 77 10 00... ...
    dfb $77, $48,   0, $77, $48,   0, $b3, $48,   0, $b3, $48,   1    ; 9c5b: 77 48 00... ...
    dfb $b3, $48,   0, $b3, $48,   0, $b3, $48,   0, $97, $48,   0    ; 9c67: b3 48 00... 3..
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $97, $48,   0    ; 9c73: 97 48 00... ...
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $97, $48,   0    ; 9c7f: 97 48 00... ...
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $97, $48,   0    ; 9c8b: 97 48 00... ...
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $97, $48,   0    ; 9c97: 97 48 00... ...
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $97, $48,   0    ; 9ca3: 97 48 00... ...
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $97, $48,   0    ; 9caf: 97 48 00... ...
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $97, $48,   0    ; 9cbb: 97 48 00... ...
    dfb $97, $48,   0, $97, $48,   0, $97, $48,   0, $73, $48,   0    ; 9cc7: 97 48 00... ...
    dfb $73, $48,   0, $73, $48,   0, $73, $48,   0, $73, $48,   0    ; 9cd3: 73 48 00... ...
    dfb $73, $48,   0, $73, $48,   0, $73, $48,   0, $73, $48,   0    ; 9cdf: 73 48 00... ...
    dfb $73, $48,   0, $73, $48,   0, $73, $48,   0, $73, $48,   0    ; 9ceb: 73 48 00... ...
    dfb $73, $48,   0, $73, $48,   0, $73, $48,   0, $73, $48,   0    ; 9cf7: 73 48 00... ...
    dfb $73, $48,   0, $73, $48,   0, $73, $48,   0, $73, $48,   0    ; 9d03: 73 48 00... ...
    dfb $9b, $48,   0, $9b, $48,   0, $9b, $48,   1, $9b, $48,   0    ; 9d0f: 9b 48 00... ...
    dfb $9b, $48,   0, $9b, $48,   0, $73, $48,   0, $73, $48,   0    ; 9d1b: 9b 48 00... ...
    dfb $73, $48,   2, $73, $48,   0, $73, $48,   0, $73, $48,   0    ; 9d27: 73 48 02... ...
    dfb $73, $48,   0, $73, $48,   0, $73, $48,   0, $b3, $48,   0    ; 9d33: 73 48 00... ...
    dfb $b3, $48,   0, $b3, $48,   1, $b3, $48,   0, $b3, $48,   0    ; 9d3f: b3 48 00... 3..
    dfb $b3, $48,   0, $73, $48,   0, $73, $48,   2, $73, $48,   0    ; 9d4b: b3 48 00... 3..
    dfb $73, $48,   0, $73, $0c,   0, $73, $0c,   0, $73, $0c,   0    ; 9d57: 73 48 00... ...
    dfb $b3, $0c,   0, $b3, $0c,   1, $b3, $0c,   0, $b3, $0c,   0    ; 9d63: b3 0c 00... 3..
    dfb $b3, $0c,   0, $b3, $0c,   1, $b3, $0c,   0, $b3, $0c,   0    ; 9d6f: b3 0c 00... 3..
    dfb $b3, $0c,   0, $43, $0c,   0, $43, $0c,   0, $43, $0c,   0    ; 9d7b: b3 0c 00... 3..
    dfb $2f, $0c,   0, $2f, $0c,   0, $2f, $0c,   0, $2f, $0c,   0    ; 9d87: 2f 0c 00... ...
    dfb $2f, $0c,   0, $2f, $0c,   0, $2f, $0c,   0, $2f, $0c,   0    ; 9d93: 2f 0c 00... ...
    dfb $2f, $0c,   0, $2f, $0c,   0, $2f, $0c,   0, $2f, $0c,   0    ; 9d9f: 2f 0c 00... ...
    dfb $2f, $0c,   0, $87, $0c,   0, $87, $0c,   0, $87, $0c,   1    ; 9dab: 2f 0c 00... ...
    dfb $87, $0c,   0, $87, $0c,   0, $87, $0c,   0, $5f, $0c,   0    ; 9db7: 87 0c 00... ...
    dfb $5f, $0c,   0, $5f, $0c,   0, $b3, $0c,   0, $b3, $0c,   0    ; 9dc3: 5f 0c 00... ...
    dfb $b3, $0c,   0, $b3, $0c,   2, $b3, $0c,   0, $b3, $0c,   0    ; 9dcf: b3 0c 00... 3..
    dfb $b3, $0c,   0, $b3, $0c,   0, $b3, $0c,   0, $b3, $0c,   0    ; 9ddb: b3 0c 00... 3..
    dfb $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0    ; 9de7: b3 5c 00... 3..
    dfb $b3, $84,   0, $b3, $84,   0, $b3, $84,   0, $b3, $84,   0    ; 9df3: b3 84 00... 3..
    dfb $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0    ; 9dff: b3 a0 00... 3 .
    dfb $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0    ; 9e0b: b3 a0 00... 3 .
    dfb $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0    ; 9e17: b3 a0 00... 3 .
    dfb $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0, $b3, $a0,   0    ; 9e23: b3 a0 00... 3 .
    dfb $b3, $a0,   0, $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0    ; 9e2f: b3 a0 00... 3 .
    dfb $b3, $5c,   0, $b3, $5c,   2, $b3, $5c,   0, $b3, $5c,   0    ; 9e3b: b3 5c 00... 3..
    dfb $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0    ; 9e47: b3 5c 00... 3..
    dfb $b3, $5c, $40, $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0    ; 9e53: b3 5c 40... 3..
    dfb $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0    ; 9e5f: b3 5c 00... 3..
    dfb $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0    ; 9e6b: b3 5c 00... 3..
    dfb $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0, $b3, $5c,   0    ; 9e77: b3 5c 00... 3..
    dfb $b3, $5c,   0, $b3, $58,   0, $b3, $58,   0, $b3, $58,   0    ; 9e83: b3 5c 00... 3..
    dfb $b3, $58,   0, $b3, $58,   0, $b3, $58,   2, $b3, $58,   0    ; 9e8f: b3 58 00... 3..
    dfb $b3, $58,   0, $b3, $58,   0, $b3, $58,   0, $b3, $58,   0    ; 9e9b: b3 58 00... 3..
    dfb $b3, $58,   0, $b3, $58,   0, $b3, $58,   0, $b3, $58,   0    ; 9ea7: b3 58 00... 3..
    dfb $b3, $58,   0, $b3, $58,   0, $b3, $10,   0, $b3, $10,   0    ; 9eb3: b3 58 00... 3..
    dfb $b3, $10,   0, $b3, $10,   0, $b3, $10,   0, $b3, $10,   0    ; 9ebf: b3 10 00... 3..
    dfb $b3, $10,   0, $b3, $10,   0, $b3, $10,   0, $b3, $10,   0    ; 9ecb: b3 10 00... 3..
    dfb $b3, $10,   0, $b3, $10,   0, $b3, $10,   0, $b3, $10,   0    ; 9ed7: b3 10 00... 3..
    dfb $b3, $58,   0, $b3, $58,   1, $b3, $58,   0, $b3, $58,   0    ; 9ee3: b3 58 00... 3..
    dfb $af, $58,   0, $af, $4c,   0, $b3, $48,   0, $b3, $48,   1    ; 9eef: af 58 00... /..
    dfb $b3, $48,   0, $b3, $48,   0, $b3, $38,   0, $af, $3c,   0    ; 9efb: b3 48 00... 3..
    dfb $ab, $38,   0, $a7, $38,   0, $a7, $38,   0, $a7, $38,   0    ; 9f07: ab 38 00... +..
    dfb $a7, $38,   0, $ab, $3c,   0, $ab, $40,   0, $b3, $40,   0    ; 9f13: a7 38 00... '..
    dfb $b3, $44,   2, $b3, $44,   0, $b3, $44,   0, $b3, $40,   0    ; 9f1f: b3 44 02... 3..
    dfb $af, $3c,   0, $ab, $38,   0, $a7, $34,   0, $a3, $30,   0    ; 9f2b: af 3c 00... /..
    dfb $9b, $18,   0, $9b, $18,   1, $9b, $18,   0, $9b, $18,   0    ; 9f37: 9b 18 00... ...
    dfb $a3, $14,   0, $a7, $18,   0, $ab, $1c,   0, $b3, $20,   0    ; 9f43: a3 14 00... #..
    dfb $b3, $38,   1, $b3, $38,   0, $b3, $38,   0, $b3, $38,   0    ; 9f4f: b3 38 01... 3..
    dfb $af, $4c,   0, $ab, $38,   0, $ab, $38,   1, $ab, $38,   0    ; 9f5b: af 4c 00... /..
    dfb $ab, $38,   0, $ab, $38,   0, $a7, $34,   0, $a7, $30,   0    ; 9f67: ab 38 00... +..
    dfb $a3, $2c,   0, $a3, $2c,   1, $a3, $2c,   0, $a3, $2c,   0    ; 9f73: a3 2c 00... #..
    dfb $9f, $2c,   0, $9f, $30,   0, $9f, $2c,   0, $9b, $28,   0    ; 9f7f: 9f 2c 00... ...
    dfb $9b, $24,   2, $9b, $24,   0, $9b, $24,   0, $9b, $28,   0    ; 9f8b: 9b 24 02... ...
    dfb $97, $2c,   0, $9b, $2c,   0, $9f, $30,   0, $9f, $30,   0    ; 9f97: 97 2c 00... ...
    dfb $a3, $34,   0, $a3, $38,   0, $a3, $3c,   0, $af, $3c,   0    ; 9fa3: a3 34 00... #..
    dfb $b3, $38,   0, $b3, $34,   0, $af, $34,   0, $9b, $38,   0    ; 9faf: b3 38 00... 3..
    dfb $9b, $34,   0, $97, $30,   0, $8f, $2c,   0, $8f, $2c,   1    ; 9fbb: 9b 34 00... ...
    dfb $8f, $2c,   0, $8f, $2c,   0, $83, $24,   0, $83, $20,   0    ; 9fc7: 8f 2c 00... ...
    dfb $87, $24,   0, $9b, $24,   0, $af, $28,   0, $af, $2c,   0    ; 9fd3: 87 24 00... ...
    dfb $b3, $30,   0, $b3, $34,   2, $b3, $38,   0, $b3, $3c,   0    ; 9fdf: b3 30 00... 3..
    dfb $b3, $3c,   0, $af, $38,   0, $af, $34,   0, $ab, $34,   0    ; 9feb: b3 3c 00... 3..
    dfb $a7, $30,   0, $a3, $2c,   0, $a7, $28,   0, $ab, $24,   0    ; 9ff7: a7 30 00... '..
    dfb $ab, $24,   0, $b3, $20,   0, $b3, $20,   1, $b3, $20,   0    ; a003: ab 24 00... +..
    dfb $b3, $20,   0, $b3, $20,   0, $af, $2c,   0, $ab, $30,   0    ; a00f: b3 20 00... 3..
    dfb $ab, $30,   0, $af, $34,   0, $b3, $34,   0, $b3, $3c,   2    ; a01b: ab 30 00... +..
    dfb $b3, $40,   0, $b3, $44,   0, $b3, $44,   0, $b3, $44,   0    ; a027: b3 40 00... 3..
    dfb $b3, $50,   0, $af, $54,   0, $ab, $5c,   0, $ab, $60,   0    ; a033: b3 50 00... 3..
    dfb $af, $64,   0, $b3, $60,   0, $b3, $60,   2, $b3, $68,   0    ; a03f: af 64 00... /..
    dfb $b3, $68,   0, $b3, $6c,   0, $b3, $6c,   0, $b3, $6c,   1    ; a04b: b3 68 00... 3..
    dfb $b3, $6c,   0, $b3, $6c,   0, $b3, $64,   0, $b3, $60,   2    ; a057: b3 6c 00... 3..
    dfb $b3, $60,   0, $b3, $5c,   0, $b3, $5c,   0, $b3, $58,   0    ; a063: b3 60 00... 3..
    dfb $af, $58,   0, $ab, $58,   0, $a7, $54,   0, $a3, $44,   0    ; a06f: af 58 00... /..
    dfb $9f, $44,   0, $9f, $44,   0, $9f, $44,   0, $a3, $44,   0    ; a07b: 9f 44 00... ...
    dfb $a3, $44,   0, $a7, $34,   0, $9f, $28,   0, $9f, $28,   1    ; a087: a3 44 00... #..
    dfb $9f, $28,   0, $9f, $28,   0, $9f, $28,   0, $9b, $30,   0    ; a093: 9f 28 00... ...
    dfb $97, $38,   0, $93, $3c,   0, $8f, $3c,   0, $93, $38,   0    ; a09f: 97 38 00... ...
    dfb $93, $34,   2, $93, $34,   0, $93, $38,   0, $93, $38,   0    ; a0ab: 93 34 02... ...
    dfb $9b, $3c,   0, $9f, $40,   0, $a3, $3c,   0, $a3, $3c,   0    ; a0b7: 9b 3c 00... ...
    dfb $a7, $38,   0, $ab, $38,   0, $b3, $34,   0, $b3, $34,   0    ; a0c3: a7 38 00... '..
    dfb $b3, $34,   0, $af, $30,   0, $ab, $30,   0, $a7, $2c,   0    ; a0cf: b3 34 00... 3..
    dfb $a7, $2c,   1, $a7, $2c,   0, $a7, $28,   0, $9f, $28,   0    ; a0db: a7 2c 01... '..
    dfb $9b, $1c,   0, $9b, $14,   0, $97, $10,   0, $93, $14,   0    ; a0e7: 9b 1c 00... ...
    dfb $8f, $14,   0, $77, $18,   0, $77, $18,   1, $77, $1c,   0    ; a0f3: 8f 14 00... ...
    dfb $77, $1c,   0, $73, $18,   0, $6f, $18,   0, $6f, $20,   0    ; a0ff: 77 1c 00... ...
    dfb $73, $24,   0, $77, $28,   0, $73, $34,   0, $73, $3c,   1    ; a10b: 73 24 00... ...
    dfb $73, $3c,   0, $73, $3c,   0, $77, $38,   0, $7b, $34,   0    ; a117: 73 3c 00... ...
    dfb $7b, $34,   0, $77, $38,   0, $73, $3c,   0, $73, $3c,   0    ; a123: 7b 34 00... ...
    dfb $7b, $3c,   0, $83, $40,   0, $83, $48,   0, $87, $48,   0    ; a12f: 7b 3c 00... ...
    dfb $8b, $48,   0, $93, $4c,   0, $93, $4c,   2, $93, $4c,   0    ; a13b: 8b 48 00... ...
    dfb $93, $50,   0, $93, $50,   0, $9b, $4c,   0, $9f, $48,   0    ; a147: 93 50 00... ...
    dfb $9f, $48,   0, $a3, $48,   0, $a7, $44,   0, $a7, $40,   0    ; a153: 9f 48 00... ...
    dfb $9f, $34,   0, $9f, $34,   1, $9f, $34,   0, $9f, $34,   0    ; a15f: 9f 34 00... ...
    dfb $9f, $34,   0, $93, $24,   0, $93, $24,   0, $8f, $24,   0    ; a16b: 9f 34 00... ...
    dfb $87, $24,   0, $87, $24,   1, $87, $24,   0, $87, $24,   0    ; a177: 87 24 00... ...
    dfb $87, $24,   0, $83, $24,   0, $7f, $24,   0, $73, $24,   0    ; a183: 87 24 00... ...
    dfb $73, $1c,   2, $73, $18,   0, $73, $18,   0, $73, $1c,   0    ; a18f: 73 1c 02... ...
    dfb $77, $1c,   0, $7b, $20,   0, $83, $24,   0, $83, $28,   0    ; a19b: 77 1c 00... ...
    dfb $87, $28,   0, $87, $24,   0, $87, $20,   0, $8b, $1c,   0    ; a1a7: 87 28 00... ...
    dfb $93, $18,   0, $93, $18,   1, $93, $18,   0, $93, $18,   0    ; a1b3: 93 18 00... ...
    dfb $97, $14,   0, $9b, $18,   0, $9f, $18,   0, $9f, $1c,   0    ; a1bf: 97 14 00... ...
    dfb $9f, $20,   0, $9b, $24,   0, $93, $28,   0, $93, $2c,   1    ; a1cb: 9f 20 00... ...
    dfb $93, $2c,   0, $93, $2c,   0, $93, $2c,   0, $97, $2c,   0    ; a1d7: 93 2c 00... ...
    dfb $9b, $30,   0, $9f, $2c,   0, $af, $30,   0, $b3, $38,   0    ; a1e3: 9b 30 00... ...
    dfb $b3, $38,   1, $b3, $38,   0, $b3, $38,   0, $b3, $38,   0    ; a1ef: b3 38 01... 3..
    dfb $b3, $38,   0, $af, $30,   0, $ab, $2c,   0, $a7, $2c,   0    ; a1fb: b3 38 00... 3..
    dfb $a7, $30,   2, $a7, $30,   0, $a7, $34,   0, $a7, $34,   0    ; a207: a7 30 02... '..
    dfb $ab, $38,   0, $ab, $34,   0, $b3, $38,   0, $b3, $38,   2    ; a213: ab 38 00... +..
    dfb $b3, $3c,   0, $b3, $40,   0, $b3, $44,   0, $af, $48,   0    ; a21f: b3 3c 00... 3..
    dfb $ab, $4c,   0, $ab, $50,   1, $ab, $50,   0, $ab, $50,   0    ; a22b: ab 4c 00... +..
    dfb $ab, $4c,   0, $a7, $4c,   0, $a3, $48,   0, $9f, $48,   0    ; a237: ab 4c 00... +..
    dfb $9b, $44,   0, $97, $40,   0, $93, $3c,   0, $93, $3c,   0    ; a243: 9b 44 00... ...
    dfb $8f, $40,   0, $8b, $44,   0, $8b, $40,   0, $8f, $3c,   0    ; a24f: 8f 40 00... ...
    dfb $8f, $38,   0, $93, $34,   0, $93, $30,   0, $97, $30,   0    ; a25b: 8f 38 00... ...
    dfb $9b, $34,   0, $9f, $38,   0, $9b, $28,   0, $97, $28,   0    ; a267: 9b 34 00... ...
    dfb $97, $28,   1, $97, $28,   0, $97, $28,   0, $93, $28,   0    ; a273: 97 28 01... ...
    dfb $93, $24,   2, $93, $24,   0, $93, $20,   0, $93, $1c,   0    ; a27f: 93 24 02... ...
    dfb $8f, $20,   0, $8b, $24,   0, $8b, $28,   0, $87, $2c,   0    ; a28b: 8f 20 00... ...
    dfb $8b, $2c,   0, $8f, $28,   0, $8f, $24,   0, $93, $24,   0    ; a297: 8b 2c 00... ...
    dfb $93, $20,   0, $93, $1c,   0, $97, $20,   0, $9f, $20,   0    ; a2a3: 93 20 00... ...
    dfb $9f, $24,   0, $a3, $28,   0, $a7, $28,   0, $ab, $28,   0    ; a2af: 9f 24 00... ...
    dfb $ab, $2c,   2, $ab, $2c,   0, $ab, $2c,   0, $ab, $38,   0    ; a2bb: ab 2c 02... +..
    dfb $ab, $3c,   0, $ab, $3c,   0, $a7, $40,   0, $a3, $48,   0    ; a2c7: ab 3c 00... +..
    dfb $9f, $50,   0, $a3, $54,   0, $a7, $54,   0, $a7, $50,   0    ; a2d3: 9f 50 00... ...
    dfb $a7, $54,   0, $ab, $50,   0, $ab, $54,   0, $b3, $58,   0    ; a2df: a7 54 00... '..
    dfb $b3, $58,   1, $b3, $58,   0, $b3, $58,   0, $af, $58,   0    ; a2eb: b3 58 01... 3..
    dfb $af, $58,   0, $af, $58,   0, $ab, $58,   0, $ab, $58,   1    ; a2f7: af 58 00... /..
    dfb $ab, $58,   0, $ab, $54,   0, $ab, $54,   0, $a3, $50,   0    ; a303: ab 58 00... +..
    dfb $a3, $44,   0, $9b, $44,   0, $9b, $44,   1, $9b, $44,   0    ; a30f: a3 44 00... #..
    dfb $9b, $44,   0, $97, $34,   0, $8f, $34,   0, $8f, $34,   1    ; a31b: 9b 44 00... ...
    dfb $8f, $34,   0, $8f, $34,   0, $93, $34,   0, $8f, $20,   0    ; a327: 8f 34 00... ...
    dfb $8b, $1c,   0, $87, $20,   0, $83, $20,   0, $7f, $20,   0    ; a333: 8b 1c 00... ...
    dfb $7f, $24,   2, $7f, $24,   0, $7f, $28,   0, $7f, $28,   0    ; a33f: 7f 24 02... ...
    dfb $87, $24,   0, $8b, $28,   0, $8b, $2c,   0, $8f, $2c,   0    ; a34b: 87 24 00... ...
    dfb $93, $30,   0, $9f, $30,   0, $9f, $30,   1, $9f, $30,   0    ; a357: 93 30 00... ...
    dfb $9f, $30,   0, $9f, $3c,   0, $9b, $3c,   0, $97, $30,   0    ; a363: 9f 30 00... ...
    dfb $8f, $30,   0, $8f, $30,   1, $8f, $30,   0, $8f, $30,   0    ; a36f: 8f 30 00... ...
    dfb $93, $30,   0, $97, $38,   0, $9b, $3c,   0, $9f, $3c,   0    ; a37b: 93 30 00... ...
    dfb $a3, $40,   0, $a3, $44,   0, $9f, $44,   0, $9b, $48,   0    ; a387: a3 40 00... #..
    dfb $97, $4c,   0, $93, $48,   0, $83, $44,   0, $7f, $40,   0    ; a393: 97 4c 00... ...
    dfb $7f, $3c,   0, $7b, $3c,   0, $73, $30,   0, $73, $30,   1    ; a39f: 7f 3c 00... ...
    dfb $73, $30,   0, $73, $30,   0, $77, $30,   0, $77, $28,   0    ; a3ab: 73 30 00... ...
    dfb $6b, $24,   0, $6b, $28,   2, $6b, $2c,   0, $6b, $2c,   0    ; a3b7: 6b 24 00... ...
    dfb $6b, $28,   0, $73, $20,   0, $6b, $20,   0, $6b, $20,   1    ; a3c3: 6b 28 00... ...
    dfb $6b, $20,   0, $6b, $20,   0, $6f, $24,   0, $73, $20,   0    ; a3cf: 6b 20 00... ...
    dfb $6f, $1c,   0, $67, $1c,   0, $67, $14,   2, $67, $14,   0    ; a3db: 6f 1c 00... ...
    dfb $67, $10,   0, $67, $14,   0, $6f, $14,   0, $6f, $18,   0    ; a3e7: 67 10 00... ...
    dfb $73, $1c,   0, $73, $20,   0, $7b, $24,   0, $7f, $24,   0    ; a3f3: 73 1c 00... ...
    dfb $83, $28,   0, $83, $28,   0, $8f, $2c,   0, $93, $30,   0    ; a3ff: 83 28 00... ...
    dfb $9b, $34,   0, $a7, $34,   0, $a7, $38,   2, $a7, $3c,   0    ; a40b: 9b 34 00... ...
    dfb $a7, $3c,   0, $a7, $38,   0, $b3, $38,   0, $b3, $38,   2    ; a417: a7 3c 00... '..
    dfb $b3, $38,   0, $b3, $38,   0, $b3, $3c,   0, $af, $3c,   0    ; a423: b3 38 00... 3..
    dfb $af, $3c,   1, $af, $3c,   0, $af, $3c,   0, $af, $3c,   0    ; a42f: af 3c 01... /..
    dfb $a3, $3c,   0, $a3, $3c,   1, $a3, $3c,   0, $a3, $34,   0    ; a43b: a3 3c 00... #..
    dfb $9f, $30,   0, $9f, $30,   0, $9f, $30,   0, $8f, $28,   0    ; a447: 9f 30 00... ...
    dfb $8f, $28, $41, $8f, $28,   0, $8f, $28,   0, $83, $1c,   0    ; a453: 8f 28 41... ...
    dfb $7b, $1c,   0, $7b, $1c,   1, $7b, $1c,   0, $7b, $1c,   0    ; a45f: 7b 1c 00... ...
    dfb $7b, $20,   0, $77, $24,   0, $67, $24,   0, $67, $20,   2    ; a46b: 7b 20 00... ...
    dfb $67, $1c,   0, $67, $18,   0, $67, $14,   0, $7b, $0c,   0    ; a477: 67 1c 00... ...
    dfb $7b, $0c,   1, $7b, $0c,   0, $7b, $0c,   0, $7b, $0c,   0    ; a483: 7b 0c 01... ...
    dfb $8b, $0c,   0, $8b, $18,   0, $9b, $18,   0, $9b, $20,   1    ; a48f: 8b 0c 00... ...
    dfb $9b, $20,   0, $9b, $20,   0, $9f, $20,   0, $9f, $1c,   2    ; a49b: 9b 20 00... ...
    dfb $9f, $20,   0, $9f, $24,   0, $9f, $20,   0, $a3, $1c,   0    ; a4a7: 9f 20 00... ...
    dfb $ab, $18,   0, $ab, $14,   0, $af, $10,   0, $af, $0c,   0    ; a4b3: ab 18 00... +..
    dfb $b3, $10,   0, $ab, $10,   0, $ab, $14,   2, $ab, $18,   0    ; a4bf: b3 10 00... 3..
    dfb $ab, $1c,   0, $ab, $20,   0, $af, $24,   0, $af, $20,   0    ; a4cb: ab 1c 00... +..
    dfb $b3, $20,   0, $b3, $1c,   1, $b3, $18,   0, $b3, $14,   0    ; a4d7: b3 20 00... 3..
    dfb $b3,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a4e3: b3 08 00... 3..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a4ef: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a4fb: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a507: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a513: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a51f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a52b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a537: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a543: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a54f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a55b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a567: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a573: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a57f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a58b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a597: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a5a3: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $a7,   8,   0    ; a5af: af 08 00... /..
    dfb $9f,   8,   0, $93,   8,   0, $7f,   8,   0, $7f,   8,   0    ; a5bb: 9f 08 00... ...
    dfb $6f,   8,   0, $6f,   8,   1, $6f,   8,   0, $7f,   8,   0    ; a5c7: 6f 08 00... ...
    dfb $7f,   8,   0, $77,   8,   0, $6b,   8,   0, $6b,   8,   0    ; a5d3: 7f 08 00... ...
    dfb $6b,   8,   0, $6b,   8,   1, $6b,   8,   0, $6b,   8,   0    ; a5df: 6b 08 00... ...
    dfb $6b,   8,   0, $6b,   8,   0, $9f,   8,   0, $9f,   8,   2    ; a5eb: 6b 08 00... ...
    dfb $9f,   8,   0, $9f,   8,   2, $9f,   8,   0, $6b,   8,   0    ; a5f7: 9f 08 00... ...
    dfb $6b,   8,   0, $6b,   8,   0, $6b,   8,   1, $6b,   8,   0    ; a603: 6b 08 00... ...
    dfb $6b,   8,   0, $6b,   8,   0, $6b,   8,   0, $77,   8,   0    ; a60f: 6b 08 00... ...
    dfb $7f,   8,   0, $7f,   8,   0, $6f,   8,   0, $6f,   8,   1    ; a61b: 7f 08 00... ...
    dfb $6f,   8,   0, $7f,   8,   0, $7f,   8,   0, $93, $0c,   0    ; a627: 6f 08 00... ...
    dfb $9f, $0c,   0, $a7, $0c,   0, $af, $0c,   0, $af, $0c,   0    ; a633: 9f 0c 00... ...
    dfb $af, $0c,   0, $af, $0c,   0, $af, $14,   0, $af, $1c,   0    ; a63f: af 0c 00... /..
    dfb $af, $1c,   0, $af, $1c,   0, $af, $1c,   0, $af, $1c,   0    ; a64b: af 1c 00... /..
    dfb $af, $20,   0, $af, $20,   0, $af, $20,   0, $af, $28,   0    ; a657: af 20 00... /..
    dfb $af, $28,   0, $af, $28,   0, $af, $2c,   0, $af, $2c,   0    ; a663: af 28 00... /..
    dfb $ab, $2c,   0, $9f, $34,   0, $8f, $34,   0, $8b, $34,   0    ; a66f: ab 2c 00... +..
    dfb $8b, $34,   0, $7f, $40,   0, $6f, $48,   0, $6b, $48,   0    ; a67b: 8b 34 00... ...
    dfb $63, $48,   0, $67, $58,   0, $77, $58,   0, $83, $64,   0    ; a687: 63 48 00... ...
    dfb $83, $68,   0, $83, $60,   0, $93, $58,   0, $97, $50,   0    ; a693: 83 68 00... ...
    dfb $97, $50,   0, $a3, $50,   0, $a7, $48,   0, $a7, $48,   0    ; a69f: 97 50 00... ...
    dfb $a7, $40,   0, $ab, $3c,   0, $af, $38,   0, $af, $2c,   0    ; a6ab: a7 40 00... '..
    dfb $af, $20,   0, $af, $18,   0, $af, $14,   0, $af, $0c,   0    ; a6b7: af 20 00... /..
    dfb $af, $0c,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a6c3: af 0c 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a6cf: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a6db: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a6e7: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a6f3: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a6ff: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a70b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a717: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a723: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a72f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a73b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a747: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a753: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a75f: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0, $af,   8,   0, $af,   8,   0    ; a76b: af 08 00... /..
    dfb $af,   8,   0, $af,   8,   0,   0,   0,   0,   0,   0,   0    ; a777: af 08 00... /..
    dfb   0,   0,   0,   8,   8,   8,   8,   0,   8,   0,   0, $24    ; a783: 00 00 00... ...
    dfb $24,   0,   0,   0,   0,   0,   0, $24, $7e, $24, $24, $7e    ; a78f: 24 00 00... ...
    dfb $24,   0,   0, $10, $78, $14, $38, $50, $3c, $10,   0, $46    ; a79b: 24 00 00... ...
    dfb $26, $10,   8, $64, $62,   0,   0,   8, $14,   8, $54, $22    ; a7a7: 26 10 08... ...
    dfb $5c,   0,   0, $10,   8,   0,   0,   0,   0,   0,   0, $20    ; a7b3: 5c 00 00... ...
    dfb $10, $10, $10, $10, $20,   0,   0,   4,   8,   8,   8,   8    ; a7bf: 10 10 10... ...
    dfb   4,   0,   0,   0, $28, $10, $7c, $10, $28,   0,   0,   0    ; a7cb: 04 00 00... ...
    dfb $10, $10, $7c, $10, $10,   0,   0,   0,   0,   0,   0, $10    ; a7d7: 10 10 7c... ...
    dfb $10,   8,   0,   0,   0,   0, $7c,   0,   0,   0,   0,   0    ; a7e3: 10 08 00... ...
    dfb   0,   0,   0, $18, $18,   0,   0,   0, $40, $20, $10,   8    ; a7ef: 00 00 00... ...
    dfb   4,   0,   0, $3c, $62, $52, $4a, $46, $3c,   0,   0, $18    ; a7fb: 04 00 00... ...
    dfb $14, $10, $10, $10, $7c,   0,   0, $3c, $42, $40, $3c,   2    ; a807: 14 10 10... ...
    dfb $7e,   0,   0, $3c, $42, $30, $40, $42, $3c,   0,   0, $10    ; a813: 7e 00 00... ...
    dfb $18, $14, $12, $7e, $10,   0,   0, $7e,   2, $3e, $40, $42    ; a81f: 18 14 12... ...
    dfb $3c,   0,   0, $3c,   2, $3e, $42, $42, $3c,   0,   0, $7e    ; a82b: 3c 00 00... ...
    dfb $40, $20, $10,   8,   8,   0,   0, $3c, $42, $3c, $42, $42    ; a837: 40 20 10... ...
    dfb $3c,   0,   0, $3c, $42, $42, $7c, $40, $3c,   0,   0,   0    ; a843: 3c 00 00... ...
    dfb   0,   8,   0,   0,   8,   0,   0,   0,   8,   0,   0,   8    ; a84f: 00 08 00... ...
    dfb   8,   4,   0,   0, $20, $10,   8, $10, $20,   0,   0,   0    ; a85b: 08 04 00... ...
    dfb   0, $7c,   0, $7c,   0,   0,   0,   0,   8, $10, $20, $10    ; a867: 00 7c 00... ...
    dfb   8,   0,   0, $3c, $42, $20, $10,   0, $10,   0,   0, $3c    ; a873: 08 00 00... ...
    dfb $52, $6a, $7a,   2, $3c,   0,   0, $3c, $42, $42, $7e, $42    ; a87f: 52 6a 7a... ...
    dfb $42,   0,   0, $3e, $42, $3e, $42, $42, $3e,   0,   0, $3c    ; a88b: 42 00 00... ...
    dfb $42,   2,   2, $42, $3c,   0,   0, $1e, $22, $42, $42, $22    ; a897: 42 02 02... ...
    dfb $1e,   0,   0, $7e,   2, $3e,   2,   2, $7e,   0,   0, $7e    ; a8a3: 1e 00 00... ...
    dfb   2, $3e,   2,   2,   2,   0,   0, $3c, $42,   2, $72, $42    ; a8af: 02 3e 02... ...
    dfb $3c,   0,   0, $42, $42, $7e, $42, $42, $42,   0,   0, $7c    ; a8bb: 3c 00 00... ...
    dfb $10, $10, $10, $10, $7c,   0,   0, $40, $40, $40, $42, $42    ; a8c7: 10 10 10... ...
    dfb $3c,   0,   0, $22, $12, $0e, $12, $22, $42,   0,   0,   2    ; a8d3: 3c 00 00... ...
    dfb   2,   2,   2,   2, $7e,   0,   0, $42, $66, $5a, $42, $42    ; a8df: 02 02 02... ...
    dfb $42,   0,   0, $42, $46, $4a, $52, $62, $42,   0,   0, $3c    ; a8eb: 42 00 00... ...
    dfb $42, $42, $42, $42, $3c,   0,   0, $3e, $42, $42, $3e,   2    ; a8f7: 42 42 42... ...
    dfb   2,   0,   0, $3c, $42, $42, $4a, $52, $3c,   0,   0, $3e    ; a903: 02 00 00... ...
    dfb $42, $42, $3e, $22, $42,   0,   0, $3c,   2, $3c, $40, $42    ; a90f: 42 42 3e... ...
    dfb $3c,   0,   0, $7f,   8,   8,   8,   8,   8,   0,   0, $42    ; a91b: 3c 00 00... ...
    dfb $42, $42, $42, $42, $3c,   0,   0, $42, $42, $42, $42, $24    ; a927: 42 42 42... ...
    dfb $18,   0,   0, $42, $42, $42, $42, $5a, $24,   0,   0, $42    ; a933: 18 00 00... ...
    dfb $24, $18, $18, $24, $42,   0,   0, $41, $22, $14,   8,   8    ; a93f: 24 18 18... ...
    dfb   8,   0,   0, $7e, $20, $10,   8,   4, $7e,   0,   0, $70    ; a94b: 08 00 00... ...
    dfb $10, $10, $10, $10, $70,   0,   0,   0,   2,   4,   8, $10    ; a957: 10 10 10... ...
    dfb $20,   0,   0, $0e,   8,   8,   8,   8, $0e,   0,   0,   8    ; a963: 20 00 00... ...
    dfb $1c, $2a,   8,   8,   8,   0,   0,   0,   0,   0,   0,   0    ; a96f: 1c 2a 08... ...
    dfb   0, $ff,   0, $38, $44, $1e,   4,   4, $7e,   0,   0,   0    ; a97b: 00 ff 00... ...
    dfb $1c, $20, $3c, $22, $3c,   0,   0,   4,   4, $3c, $44, $44    ; a987: 1c 20 3c... ...
    dfb $3c,   0,   0,   0, $38,   4,   4,   4, $38,   0,   0, $20    ; a993: 3c 00 00... ...
    dfb $20, $3c, $22, $22, $3c,   0,   0,   0, $1c, $22, $1e,   2    ; a99f: 20 3c 22... ...
    dfb $1c,   0,   0, $30,   8, $18,   8,   8,   8,   0,   0,   0    ; a9ab: 1c 00 00... ...
    dfb $3c, $22, $22, $3c, $20, $1c,   0,   2,   2, $1e, $22, $22    ; a9b7: 3c 22 22... ...
    dfb $22,   0,   0,   8,   0, $0c,   8,   8, $1c,   0,   0, $20    ; a9c3: 22 00 00... ...
    dfb   0, $20, $20, $20, $24, $18,   0,   4, $14, $0c, $0c, $14    ; a9cf: 00 20 20... ...
    dfb $24,   0,   0,   8,   8,   8,   8,   8, $30,   0,   0,   0    ; a9db: 24 00 00... ...
    dfb $16, $2a, $2a, $2a, $2a,   0,   0,   0, $1e, $22, $22, $22    ; a9e7: 16 2a 2a... ...
    dfb $22,   0,   0,   0, $1c, $22, $22, $22, $1c,   0,   0,   0    ; a9f3: 22 00 00... ...
    dfb $1e, $22, $22, $1e,   2,   2,   0,   0, $3c, $22, $22, $3c    ; a9ff: 1e 22 22... ...
    dfb $20, $40,   0,   0, $38,   4,   4,   4,   4,   0,   0,   0    ; aa0b: 20 40 00... ...
    dfb $1c,   2, $1c, $20, $1e,   0,   0,   8, $1c,   8,   8,   8    ; aa17: 1c 02 1c... ...
    dfb $30,   0,   0,   0, $22, $22, $22, $22, $1c,   0,   0,   0    ; aa23: 30 00 00... ...
    dfb $22, $22, $14, $14,   8,   0,   0,   0, $22, $2a, $2a, $2a    ; aa2f: 22 22 14... ...
    dfb $14,   0,   0,   0, $22, $14,   8, $14, $22,   0,   0,   0    ; aa3b: 14 00 00... ...
    dfb $22, $22, $22, $3c, $20, $1c,   0,   0, $3e, $10,   8,   4    ; aa47: 22 22 22... ...
    dfb $3e,   0,   0, $60, $10, $0c, $10, $10, $60,   0,   0, $10    ; aa53: 3e 00 00... ...
    dfb $10, $10, $10, $10, $10,   0,   0,   6,   8, $30,   8,   8    ; aa5f: 10 10 10... ...
    dfb   6,   0,   0, $28, $14,   0,   0,   0,   0,   0, $1c, $22    ; aa6b: 06 00 00... ...
    dfb $59, $45, $45, $59, $22, $1c,   0,   0,   0,   0,   2,   0    ; aa77: 59 45 45... ...
    dfb   0,   0,   0,   0,   0,   0,   1,   0,   0,   0,   0,   0    ; aa83: 00 00 00... ...
    dfb   0,   0,   5,   0,   0,   0,   0,   0,   0,   0, $15,   0    ; aa8f: 00 00 05... ...
    dfb   0,   0,   0,   0,   0,   0, $55,   0,   0,   0,   8,   8    ; aa9b: 00 00 00... ...
    dfb   8,   8,   8, $49, $3e,   8,   8, $3e, $49,   8,   8,   8    ; aaa7: 08 08 08... ...
    dfb   8,   8,   8,   0, $2a,   0,   8,   0                        ; aab3: 08 08 08... ...
; $aabb referenced 4 times by $644a, $6450, $6456, $645c
laabb
    dfb   0, $0c,   0, $26,   1, $0d,   7, $13,   6, $14,   1, $19    ; aabb: 00 0c 00... ...
    dfb   2, $21,   8, $1c,   9, $1b,   2, $1b,   2, $1c,   5, $22    ; aac7: 02 21 08... ...
    dfb   6, $22, $0b, $1d, $0c, $1c, $0c, $17, $0d, $17, $10, $1f    ; aad3: 06 22 0b... ...
    dfb $11, $1e, $11, $16, $14, $1b, $19, $15, $19, $14, $14, $14    ; aadf: 11 1e 11... ...
    dfb $14, $15, $13, $16, $13, $17, $17, $1d, $17, $1c, $1b, $16    ; aaeb: 14 15 13... ...
    dfb $1b, $15, $1d,   9, $1e, $0a, $1e, $1a, $1d, $14, $21, $14    ; aaf7: 1b 15 1d... ...
    dfb $22, $15, $23, $16, $22, $1b, $24, $12, $25, $11, $28, $11    ; ab03: 22 15 23... ...
    dfb $28, $12, $29, $13, $25, $19, $26, $17, $27, $16, $29, $16    ; ab0f: 28 12 29... ...
    dfb $29, $17, $2c, $1c, $2b, $1d, $29, $1f, $28, $1f, $27, $1f    ; ab1b: 29 17 2c... ...
    dfb $26, $1e, $25, $1d, $25, $1c, $27, $1a, $28, $1a, $29, $1a    ; ab27: 26 1e 25... ...
    dfb $2c, $1c, $2e, $16, $2e, $15, $30, $0e, $31, $10, $31, $22    ; ab33: 2c 1c 2e... ...
    dfb $2f, $1a, $34, $1a, $32, $21, $35, $1b, $36, $1b, $39, $1e    ; ab3f: 2f 1a 34... ...
    dfb $39, $1f, $36, $22, $36, $22, $34, $20, $38, $26, $3a, $1c    ; ab4b: 39 1f 36... ...
    dfb $3b, $1b, $3c, $1b, $3d, $1b, $3e, $1b, $3e, $1c, $3f, $1d    ; ab57: 3b 1b 3c... ...
; $ab63 referenced 21 times by $6fa0, $77e4, $77fd, $7816, $7835, $784e, $7867, $7883, $78aa, $78d9, $78fe, $7917, $793c, $796b, $7990, $79a9, $79c8, $7f37, $7f85, $82ac, $844f
lab63
    dfb   4,   4,   4,   4,   4,   4,   4,   4, $84, $84, $84, $84    ; ab63: 04 04 04... ...
    dfb $84, $84, $84, $84,   4,   4,   4,   4,   4,   4,   4,   4    ; ab6f: 84 84 84... ...
    dfb $84, $84, $84, $84, $84, $84, $84, $84,   4,   4,   4,   4    ; ab7b: 84 84 84... ...
    dfb   4,   4,   4,   4, $84, $84, $84, $84, $84, $84, $84, $84    ; ab87: 04 04 04... ...
    dfb   4,   4,   4,   4,   4,   4,   4,   4, $84, $84, $84, $84    ; ab93: 04 04 04... ...
    dfb $84, $84, $84, $84, $2c, $2c, $2c, $2c, $2c, $2c, $2c, $2c    ; ab9f: 84 84 84... ...
    asc ",,,,,,,,"                                                    ; abab: ac ac ac... ,,,
    dfb $2c, $2c, $2c, $2c, $2c, $2c, $2c, $2c                        ; abb3: 2c 2c 2c... ...
    asc ",,,,,,,,"                                                    ; abbb: ac ac ac... ,,,
    dfb $2c, $2c, $2c, $2c, $2c, $2c, $2c, $2c                        ; abc3: 2c 2c 2c... ...
    asc ",,,,,,,,"                                                    ; abcb: ac ac ac... ,,,
    dfb $2c, $2c, $2c, $2c, $2c, $2c, $2c, $2c                        ; abd3: 2c 2c 2c... ...
    asc ",,,,,,,,"                                                    ; abdb: ac ac ac... ,,,
    dfb $54, $54, $54, $54, $54, $54, $54, $54                        ; abe3: 54 54 54... ...
    asc "TTTTTTTT"                                                    ; abeb: d4 d4 d4... TTT
    dfb $54, $54, $54, $54, $54, $54, $54, $54                        ; abf3: 54 54 54... ...
    asc "TTTTTTTT"                                                    ; abfb: d4 d4 d4... TTT
    dfb $54, $54, $54, $54, $54, $54, $54, $54                        ; ac03: 54 54 54... ...
    asc "TTTTTTTT"                                                    ; ac0b: d4 d4 d4... TTT
    dfb $54, $54, $54, $54, $54, $54, $54, $54                        ; ac13: 54 54 54... ...
    asc "TTTTTTTT"                                                    ; ac1b: d4 d4 d4... TTT
; $ac23 referenced 21 times by $6fa9, $77ec, $7805, $781e, $783d, $7856, $786f, $788b, $78b5, $78e4, $7906, $7922, $7947, $7976, $7998, $79b4, $79d3, $7f42, $7f90, $82b5, $8457
lac23
    dfb   0,   4,   8, $0c, $10, $14, $18, $1c,   0,   4,   8, $0c    ; ac23: 00 04 08... ...
    dfb $10, $14, $18, $1c,   1,   5,   9, $0d, $11, $15, $19, $1d    ; ac2f: 10 14 18... ...
    dfb   1,   5,   9, $0d, $11, $15, $19, $1d,   2,   6, $0a, $0e    ; ac3b: 01 05 09... ...
    dfb $12, $16, $1a, $1e,   2,   6, $0a, $0e, $12, $16, $1a, $1e    ; ac47: 12 16 1a... ...
    dfb   3,   7, $0b, $0f, $13, $17, $1b, $1f,   3,   7, $0b, $0f    ; ac53: 03 07 0b... ...
    dfb $13, $17, $1b, $1f,   0,   4,   8, $0c, $10, $14, $18, $1c    ; ac5f: 13 17 1b... ...
    dfb   0,   4,   8, $0c, $10, $14, $18, $1c,   1,   5,   9, $0d    ; ac6b: 00 04 08... ...
    dfb $11, $15, $19, $1d,   1,   5,   9, $0d, $11, $15, $19, $1d    ; ac77: 11 15 19... ...
    dfb   2,   6, $0a, $0e, $12, $16, $1a, $1e,   2,   6, $0a, $0e    ; ac83: 02 06 0a... ...
    dfb $12, $16, $1a, $1e,   3,   7, $0b, $0f, $13, $17, $1b, $1f    ; ac8f: 12 16 1a... ...
    dfb   3,   7, $0b, $0f, $13, $17, $1b, $1f,   0,   4,   8, $0c    ; ac9b: 03 07 0b... ...
    dfb $10, $14, $18, $1c,   0,   4,   8, $0c, $10, $14, $18, $1c    ; aca7: 10 14 18... ...
    dfb   1,   5,   9, $0d, $11, $15, $19, $1d,   1,   5,   9, $0d    ; acb3: 01 05 09... ...
    dfb $11, $15, $19, $1d,   2,   6, $0a, $0e, $12, $16, $1a, $1e    ; acbf: 11 15 19... ...
    dfb   2,   6, $0a, $0e, $12, $16, $1a, $1e,   3,   7, $0b, $0f    ; accb: 02 06 0a... ...
    dfb $13, $17, $1b, $1f,   3,   7, $0b, $0f, $13, $17, $1b, $1f    ; acd7: 13 17 1b... ...
; A table of 2 bytes, indexed by X (0 or 1), read at $7f59
; $ace3 referenced 1 time by $7f59
lace3
    dfb $0f, $78                                                      ; ace3: 0f 78       ..
; $ace5 referenced 2 times by $640b, $6b58
lace5
    dfb 0, 7, $0e, $15, $1c                                           ; ace5: 00 07 0e... ...
; $acea referenced 1 time by $6419
lacea
    dfb $0a, 2, $12, 1, $13                                           ; acea: 0a 02 12... ...
; $acef referenced 2 times by $6401, $641e
lacef
    dfb 8, $10, $10, $18, $18                                         ; acef: 08 10 10... ...
; $acf4 referenced 1 time by $63fc
lacf4
    dfb $11, 9, $19, 8, $1a                                           ; acf4: 11 09 19... ...
; The low bytes of a table of 32 pointers (loaded at $80ad)
; $acf9 referenced 1 time by $80ad
lacf9
    dfb <lae04                                                        ; acf9: 04          .
    dfb <lae25                                                        ; acfa: 25          .
    dfb <lae05                                                        ; acfb: 05          .
    dfb <lae26                                                        ; acfc: 26          .
    dfb <lae54                                                        ; acfd: 54          .
    dfb <lae75                                                        ; acfe: 75          .
    dfb <lae55                                                        ; acff: 55          .
    dfb <lae76                                                        ; ad00: 76          .
    dfb <laea4                                                        ; ad01: a4          $
    dfb <laec5                                                        ; ad02: c5          E
    dfb <laea5                                                        ; ad03: a5          %
    dfb <laec6                                                        ; ad04: c6          F
    dfb <laef4                                                        ; ad05: f4          t
    dfb <laf15                                                        ; ad06: 15          .
    dfb <laef5                                                        ; ad07: f5          u
    dfb <laf16                                                        ; ad08: 16          .
    dfb <laf44                                                        ; ad09: 44          .
    dfb <laf65                                                        ; ad0a: 65          .
    dfb <laf45                                                        ; ad0b: 45          .
    dfb <laf66                                                        ; ad0c: 66          .
    dfb <laf94                                                        ; ad0d: 94          .
    dfb <lafb5                                                        ; ad0e: b5          5
    dfb <laf95                                                        ; ad0f: 95          .
    dfb <lafb6                                                        ; ad10: b6          6
    dfb <lafe4                                                        ; ad11: e4          d
    dfb <lb005                                                        ; ad12: 05          .
    dfb <lafe5                                                        ; ad13: e5          e
    dfb <lb006                                                        ; ad14: 06          .
    dfb <lb034                                                        ; ad15: 34          .
    dfb <lb055                                                        ; ad16: 55          .
    dfb <lb035                                                        ; ad17: 35          .
    dfb <lb056                                                        ; ad18: 56          .
; The high bytes of the table of pointers
; $ad19 referenced 1 time by $80b3
lad19
    dfb >lae04                                                        ; ad19: ae          .
    dfb >lae25                                                        ; ad1a: ae          .
    dfb >lae05                                                        ; ad1b: ae          .
    dfb >lae26                                                        ; ad1c: ae          .
    dfb >lae54                                                        ; ad1d: ae          .
    dfb >lae75                                                        ; ad1e: ae          .
    dfb >lae55                                                        ; ad1f: ae          .
    dfb >lae76                                                        ; ad20: ae          .
    dfb >laea4                                                        ; ad21: ae          .
    dfb >laec5                                                        ; ad22: ae          .
    dfb >laea5                                                        ; ad23: ae          .
    dfb >laec6                                                        ; ad24: ae          .
    dfb >laef4                                                        ; ad25: ae          .
    dfb >laf15                                                        ; ad26: af          /
    dfb >laef5                                                        ; ad27: ae          .
    dfb >laf16                                                        ; ad28: af          /
    dfb >laf44                                                        ; ad29: af          /
    dfb >laf65                                                        ; ad2a: af          /
    dfb >laf45                                                        ; ad2b: af          /
    dfb >laf66                                                        ; ad2c: af          /
    dfb >laf94                                                        ; ad2d: af          /
    dfb >lafb5                                                        ; ad2e: af          /
    dfb >laf95                                                        ; ad2f: af          /
    dfb >lafb6                                                        ; ad30: af          /
    dfb >lafe4                                                        ; ad31: af          /
    dfb >lb005                                                        ; ad32: b0          0
    dfb >lafe5                                                        ; ad33: af          /
    dfb >lb006                                                        ; ad34: b0          0
    dfb >lb034                                                        ; ad35: b0          0
    dfb >lb055                                                        ; ad36: b0          0
    dfb >lb035                                                        ; ad37: b0          0
    dfb >lb056                                                        ; ad38: b0          0
; The low bytes of a table of 8 pointers (loaded at $8099)
; $ad39 referenced 1 time by $8099
lad39
    dfb <lae24                                                        ; ad39: 24          .
    dfb <lae74                                                        ; ad3a: 74          .
    dfb <laec4                                                        ; ad3b: c4          D
    dfb <laf14                                                        ; ad3c: 14          .
    dfb <laf64                                                        ; ad3d: 64          .
    dfb <lafb4                                                        ; ad3e: b4          4
    dfb <lb004                                                        ; ad3f: 04          .
    dfb <lb054                                                        ; ad40: 54          .
; The high bytes of the table of pointers
; $ad41 referenced 1 time by $809f
lad41
    dfb >lae24                                                        ; ad41: ae          .
    dfb >lae74                                                        ; ad42: ae          .
    dfb >laec4                                                        ; ad43: ae          .
    dfb >laf14                                                        ; ad44: af          /
    dfb >laf64                                                        ; ad45: af          /
    dfb >lafb4                                                        ; ad46: af          /
    dfb >lb004                                                        ; ad47: b0          0
    dfb >lb054                                                        ; ad48: b0          0
; A table of 4 bytes, indexed by X (0 to 3), read at $80bd
; $ad49 referenced 1 time by $80bd
lad49
    dfb 4, 3, 2, 1                                                    ; ad49: 04 03 02... ...
; A table of 4 bytes, indexed by X (0 to 3), read at $80c2
; $ad4d referenced 1 time by $80c2
lad4d
    dfb 2, 3, 2, 3                                                    ; ad4d: 02 03 02... ...
; A table of 4 bytes, indexed by X (0 to 3), read at $80c7
; $ad51 referenced 1 time by $80c7
lad51
    dfb 1, 1, 0, 0                                                    ; ad51: 01 01 00... ...
; The low bytes of a table of 4 pointers (loaded at $811a)
; $ad55 referenced 1 time by $811a
lad55
    dfb <ladb0                                                        ; ad55: b0          0
    dfb <ladda                                                        ; ad56: da          Z
    dfb <ladbf                                                        ; ad57: bf          ?
    dfb <lade9                                                        ; ad58: e9          i
; The high bytes of the table of pointers
; $ad59 referenced 1 time by $8120
lad59
    dfb >ladb0                                                        ; ad59: ad          -
    dfb >ladda                                                        ; ad5a: ad          -
    dfb >ladbf                                                        ; ad5b: ad          -
    dfb >lade9                                                        ; ad5c: ad          -
; A table of 4 bytes, indexed by X (0 to 3), read at $8108
; $ad5d referenced 1 time by $8108
lad5d
    dfb $be, $e8                                                      ; ad5d: be e8       >h
; A table of 4 bytes, indexed by X (0 to 3), read at $810e
; $ad5f referenced 1 time by $810e
lad5f
    dfb $ad, $ad                                                      ; ad5f: ad ad       --
; A table of 4 bytes, indexed by X (0 to 3), read at $812a
; $ad61 referenced 1 time by $812a
lad61
    dfb 1, 1, 2, 2                                                    ; ad61: 01 01 02... ...
; The low bytes of a table of 2 pointers (loaded at $822b)
; $ad65 referenced 1 time by $822b
lad65
    dfb <lb210                                                        ; ad65: 10          .
    dfb <lb222                                                        ; ad66: 22          .
; The high bytes of the table of pointers
; $ad67 referenced 1 time by $8231
lad67
    dfb >lb210                                                        ; ad67: b2          2
    dfb >lb222                                                        ; ad68: b2          2
; The low bytes of a table of 2 pointers (loaded at $8208)
; $ad69 referenced 1 time by $8208
lad69
    dfb <lb216                                                        ; ad69: 16          .
    dfb <lb227                                                        ; ad6a: 27          .
; The high bytes of the table of pointers
; $ad6b referenced 1 time by $820e
lad6b
    dfb >lb216                                                        ; ad6b: b2          2
    dfb >lb227                                                        ; ad6c: b2          2
; A table of 2 bytes, indexed by X (0 or 1), read at $8214 and $8237
; $ad6d referenced 2 times by $8214, $8237
lad6d
    dfb 6, 5                                                          ; ad6d: 06 05       ..
; The low bytes of a table of 3 pointers (loaded at $81cb; as many as point into the program)
; $ad6f referenced 1 time by $81cb
lad6f
    dfb <lb1c4                                                        ; ad6f: c4          D
    dfb <lb1df                                                        ; ad70: df          _
    dfb <lb1c5                                                        ; ad71: c5          E
; The high bytes of the table of pointers
; $ad72 referenced 1 time by $81d1
lad72
    dfb >lb1c4                                                        ; ad72: b1          1
    dfb >lb1df                                                        ; ad73: b1          1
    dfb >lb1c5                                                        ; ad74: b1          1
; A table of 4 bytes, indexed by X (0 to 3), read at $81d7
; $ad75 referenced 1 time by $81d7
lad75
    dfb 3, 2, 1                                                       ; ad75: 03 02 01    ...
; $ad78 referenced 1 time by $81c6
lad78
    dfb 1                                                             ; ad78: 01          .
    dfb 0, 0                                                          ; ad79: 00 00       ..
; The low bytes of a table of 2 pointers (loaded at $817b)
; $ad7b referenced 1 time by $817b
lad7b
    dfb <lb1f8                                                        ; ad7b: f8          x
    dfb <lb201                                                        ; ad7c: 01          .
; The high bytes of the table of pointers
; $ad7d referenced 1 time by $8181
lad7d
    dfb >lb1f8                                                        ; ad7d: b1          1
    dfb >lb201                                                        ; ad7e: b2          2
; A table of 2 bytes, indexed by X (0 or 1), read at $8160
; $ad7f referenced 1 time by $8160
lad7f
    dfb 0                                                             ; ad7f: 00          .
; A table of 2 bytes, indexed by X (0 or 1), read at $8166
; $ad80 referenced 1 time by $8166
lad80
    dfb $b2                                                           ; ad80: b2          2
; A table of 2 bytes, indexed by X (0 or 1), read at $8172
; $ad81 referenced 1 time by $8172
lad81
    dfb 1, 2                                                          ; ad81: 01 02       ..
; The low bytes of a table of 4 pointers (loaded at $805e)
; $ad83 referenced 2 times by $805e, $83af
lad83
    dfb <lb084                                                        ; ad83: 84          .
    dfb <lb0d4                                                        ; ad84: d4          T
    dfb <lb124                                                        ; ad85: 24          .
    dfb <lb174                                                        ; ad86: 74          .
; The high bytes of the table of pointers
; $ad87 referenced 2 times by $8064, $83b5
lad87
    dfb >lb084                                                        ; ad87: b0          0
    dfb >lb0d4                                                        ; ad88: b0          0
    dfb >lb124                                                        ; ad89: b1          1
    dfb >lb174                                                        ; ad8a: b1          1
; The low bytes of a table of 4 pointers (loaded at $839b)
; $ad8b referenced 1 time by $839b
lad8b
    dfb <lb0a4                                                        ; ad8b: a4          $
    dfb <lb0f4                                                        ; ad8c: f4          t
    dfb <lb144                                                        ; ad8d: 44          .
    dfb <lb194                                                        ; ad8e: 94          .
; The high bytes of the table of pointers
; $ad8f referenced 1 time by $83a1
lad8f
    dfb >lb0a4                                                        ; ad8f: b0          0
    dfb >lb0f4                                                        ; ad90: b0          0
    dfb >lb144                                                        ; ad91: b1          1
    dfb >lb194                                                        ; ad92: b1          1
    dfb 0, 0                                                          ; ad93: 00 00       ..
; $ad95 referenced 2 times by $6fac, $7f0b
lad95
    dfb $20, $40                                                      ; ad95: 20 40       ..
; A table of 8 bytes, indexed by X (0 to 7), read at $7747 and $7751
; $ad97 referenced 2 times by $7747, $7751
lad97
    dfb 0, 1, 1, 0, 2, 0, $10, 0                                      ; ad97: 00 01 01... ...
; A table of 13 bytes, indexed by X (0 to 12), read at $8693
; $ad9f referenced 1 time by $8693
lad9f
    dfb 1, 2, 4, 8, $10, $20, $40, $80, 3, $0c, $60, $8e, $f0         ; ad9f: 01 02 04... ... ; bitmask
; $adac referenced 1 time by $6021
ladac
    dfb 4, 8, 6, 4                                                    ; adac: 04 08 06... ...
ladb0
    dfb $41, $41, $41, $63, $63, $7f, $3e, $22, $3e, $1c, $1c, 8, 8   ; adb0: 41 41 41... ...
    dfb   8, $10                                                      ; adbd: 08 10       ..
ladbf
    dfb 8, $10, 8, $10, 8, $30, $0c, $30, $0c, $70, $0f, $60, 7, $20  ; adbf: 08 10 08... ...
    dfb 4, $60, 7, $40, 3, $40,   3,   0,   1,   0,   1,   0, 1       ; adcd: 04 60 07... ...
ladda
    dfb $55, $5d, $49, $6b, $63, $7f, $3e, $22, $3e, $1c, $1c, 8, 8   ; adda: 55 5d 49... ...
    dfb   8, $50                                                      ; ade7: 08 50       ..
lade9
    dfb $0a, $50, $0b, $10,   9, $30, $0d, $30, $0c, $70, $0f, $60, 7 ; ade9: 0a 50 0b... ...
    dfb $20,   4, $60,   7, $40,   3, $40,   3,   0,   1,   0,   1, 0 ; adf6: 20 04 60... ...
    dfb   1                                                           ; ae03: 01          .
lae04
    dfb $7c                                                           ; ae04: 7c          .
lae05
    dfb $1f, $7c, $1f, $70,   7, $70,   7, $20,   2, $70,   7, $7c    ; ae05: 1f 7c 1f... ...
    dfb $1f, $7e, $3f, $7f, $7f, $7f, $7f, $7f, $7f, $7e, $3f, $7c    ; ae11: 1f 7e 3f... ...
    dfb $1f, $70,   7, $40,   1, $40,   1                             ; ae1d: 1f 70 07... ...
lae24
    dfb $40                                                           ; ae24: 40          .
lae25
    dfb $7f                                                           ; ae25: 7f          .
lae26
    dfb   3, $40, $7f,   3,   0, $7e,   0,   0, $7e, 0,   0, $24      ; ae26: 03 40 7f... ...
    dfb   0,   0, $7e,   0, $40, $7f,   3, $60, $7f, 7, $70, $7f      ; ae32: 00 00 7e... ...
    dfb $0f, $70, $7f, $0f, $70, $7f, $0f, $60, $7f, 7, $40, $7f      ; ae3e: 0f 70 7f... ...
    dfb   3,   0, $7e,   0,   0, $18,   0,   0, $18, 0                ; ae4a: 03 00 7e... ...
lae54
    dfb $7c                                                           ; ae54: 7c          .
lae55
    dfb $1f, $7c, $1f, $70, 7, $70,   7, $20,   2, $78,   3, $7c      ; ae55: 1f 7c 1f... ...
    dfb   1, $7c,   3, $7c, 7, $78, $0f, $70, $0f, $60, $0f, $70      ; ae61: 01 7c 03... ...
    dfb $0f, $58,   7,   8, 2,   0,   0                               ; ae6d: 0f 58 07... ...
lae74
    dfb $40                                                           ; ae74: 40          .
lae75
    dfb $7f                                                           ; ae75: 7f          .
lae76
    dfb 3, $40, $7f, 3,   0, $7e, 0,   0, $7e, 0, 0, $24, 0, 0, $3f   ; ae76: 03 40 7f... ...
    dfb 0, $40, $1f, 0, $40, $3f, 0, $40, $7f, 0, 0, $7f, 1, 0, $7e   ; ae85: 00 40 1f... ...
    dfb 1,   0, $7c, 1,   0, $7e, 1,   0, $7b, 0, 0, $21, 0, 0,   0   ; ae94: 01 00 7c... ...
    dfb 0                                                             ; aea3: 00          .
laea4
    dfb $7c                                                           ; aea4: 7c          .
laea5
    dfb $1f, $7c, $1f, $70, 7, $70, 7, $20, 2, $70, 3, $78, 1, $7c    ; aea5: 1f 7c 1f... ...
    dfb   3, $60,   7, $40, 7, $40, 7, $60, 7, $30, 7, $18, 3,   0    ; aeb3: 03 60 07... ...
    dfb   1,   0,   0                                                 ; aec1: 01 00 00    ...
laec4
    dfb $40                                                           ; aec4: 40          .
laec5
    dfb $7f                                                           ; aec5: 7f          .
laec6
    dfb 3, $40, $7f, 3,   0, $7e, 0, 0, $7e, 0, 0, $24, 0, 0, $3e     ; aec6: 03 40 7f... ...
    dfb 0,   0, $1f, 0, $40, $3f, 0, 0, $7c, 0, 0, $78, 0, 0, $78     ; aed5: 00 00 1f... ...
    dfb 0,   0, $7c, 0,   0, $76, 0, 0, $33, 0, 0, $10, 0, 0,   0     ; aee4: 00 00 7c... ...
    dfb 0                                                             ; aef3: 00          .
laef4
    dfb $7c                                                           ; aef4: 7c          .
laef5
    dfb $1f, $7c, $1f, $70, 7, $70,   7, $20,   2, $78, 3, $7c        ; aef5: 1f 7c 1f... ...
    dfb   1, $44,   3,   4, 7, $64, $0e, $68, $0c, $10, 8, $30        ; af01: 01 44 03... ...
    dfb   8, $48,   4,   8, 3,   0,   0                               ; af0d: 08 48 04... ...
laf14
    dfb $40                                                           ; af14: 40          .
laf15
    dfb $7f                                                           ; af15: 7f          .
laf16
    dfb 3, $40, $7f, 3,   0, $7e, 0,   0, $7e, 0,   0, $24, 0, 0, $3f ; af16: 03 40 7f... ...
    dfb 0, $40, $1f, 0, $40, $38, 0, $40, $70, 0, $40, $6c, 1, 0, $4d ; af25: 00 40 1f... ...
    dfb 1,   0,   2, 1,   0,   6, 1,   0, $49, 0,   0, $31, 0, 0,   0 ; af34: 01 00 02... ...
    dfb 0                                                             ; af43: 00          .
laf44
    dfb $7c                                                           ; af44: 7c          .
laf45
    dfb $1f, $7c, $1f, $70,   7, $70,   7, $20,   2, $70,   7, $0c    ; af45: 1f 7c 1f... ...
    dfb $18,   2, $20,   1, $40, $41, $41, $41, $41, $42, $21, $4c    ; af51: 18 02 20... ...
    dfb $19, $70,   7, $40,   1, $40,   1                             ; af5d: 19 70 07... ...
laf64
    dfb $40                                                           ; af64: 40          .
laf65
    dfb $7f                                                           ; af65: 7f          .
laf66
    dfb   3, $40, $7f,   3, 0, $7e,   0, 0, $7e,   0, 0, $24,   0     ; af66: 03 40 7f... ...
    dfb   0, $7e,   0, $40, 1,   3, $20, 0,   4, $10, 0,   8, $10     ; af73: 00 7e 00... ...
    dfb $18,   8, $10, $18, 8, $20, $18, 4, $40, $19, 3,   0, $7e     ; af80: 18 08 10... ...
    dfb   0,   0, $18,   0, 0, $18,   0                               ; af8d: 00 00 18... ...
laf94
    dfb $7c                                                           ; af94: 7c          .
laf95
    dfb $1f, $7c, $1f, $70,   7, $70,   7, $20, 2, $60, $0f, $40, $1f ; af95: 1f 7c 1f... ...
    dfb $60, $11, $70, $10, $38, $13, $18, $0b, 8,   4,   8,   6, $10 ; afa2: 60 11 70... ...
    dfb   9, $60,   8,   0,   0                                       ; afaf: 09 60 08... ...
lafb4
    dfb $40                                                           ; afb4: 40          .
lafb5
    dfb $7f                                                           ; afb5: 7f          .
lafb6
    dfb 3, $40, $7f, 3, 0, $7e, 0, 0, $7e, 0, 0, $24, 0, 0, $7c       ; afb6: 03 40 7f... ...
    dfb 1,   0, $78, 3, 0, $1c, 2, 0, $0e, 2, 0, $37, 2, 0, $33       ; afc5: 01 00 78... ...
    dfb 1,   0, $41, 0, 0, $61, 0, 0, $12, 1, 0, $0c, 1, 0,   0       ; afd4: 01 00 41... ...
    dfb 0                                                             ; afe3: 00          .
lafe4
    dfb $7c                                                           ; afe4: 7c          .
lafe5
    dfb $1f, $7c, $1f, $70, 7, $70, 7, $20, 2, $60, 7, $40, $0f, $60  ; afe5: 1f 7c 1f... ...
    dfb $1f, $70,   3, $70, 1, $70, 1, $70, 3, $70, 6, $60, $0c, $40  ; aff3: 1f 70 03... ...
    dfb   0,   0,   0                                                 ; b001: 00 00 00    ...
lb004
    dfb $40                                                           ; b004: 40          .
lb005
    dfb $7f                                                           ; b005: 7f          .
lb006
    dfb 3, $40, $7f, 3, 0, $7e, 0, 0, $7e, 0, 0, $24, 0, 0, $7c       ; b006: 03 40 7f... ...
    dfb 0,   0, $78, 1, 0, $7c, 3, 0, $3e, 0, 0, $1e, 0, 0, $1e       ; b015: 00 00 78... ...
    dfb 0,   0, $3e, 0, 0, $6e, 0, 0, $4c, 1, 0,   8, 0, 0,   0       ; b024: 00 00 3e... ...
    dfb 0                                                             ; b033: 00          .
lb034
    dfb $7c                                                           ; b034: 7c          .
lb035
    dfb $1f, $7c, $1f, $70,   7, $70,   7, $20, 2, $60, $0f, $40      ; b035: 1f 7c 1f... ...
    dfb $1f, $60, $1f, $70, $1f, $78, $0f, $78, 7, $78,   3, $78      ; b041: 1f 60 1f... ...
    dfb   7, $70, $0d, $20,   8,   0,   0                             ; b04d: 07 70 0d... ...
lb054
    dfb $40                                                           ; b054: 40          .
lb055
    dfb $7f                                                           ; b055: 7f          .
lb056
    dfb 3, $40, $7f, 3, 0, $7e, 0, 0, $7e, 0, 0, $24, 0, 0, $7c       ; b056: 03 40 7f... ...
    dfb 1,   0, $78, 3, 0, $7c, 3, 0, $7e, 3, 0, $7f, 1, 0, $7f       ; b065: 01 00 78... ...
    dfb 0,   0, $3f, 0, 0, $7f, 0, 0, $5e, 1, 0,   4, 1, 0,   0       ; b074: 00 00 3f... ...
    dfb 0                                                             ; b083: 00          .
lb084
    dfb   4,   0, $0c,   0,   0, $41, 0, 0, 0, $10, $49, 1, $60, 7    ; b084: 04 00 0c... ...
    dfb $60, $0f, $60, $2f, $60,   3, 8, 2, 0, $10, $30, 0, $31, 0    ; b092: 60 0f 60... ...
    dfb   1, $62,   0,   0                                            ; b0a0: 01 62 00... ...
lb0a4
    dfb $20,   0, 0, $60,   0, 0, 0,   8, 4, 0,   0, 0, 0,   0, 1     ; b0a4: 20 00 00... ...
    dfb $48, $0c, 0,   0, $3e, 0, 0, $7e, 0, 0, $7e, 2, 0, $1e, 0     ; b0b3: 48 0c 00... ...
    dfb $40, $10, 0,   0,   0, 1, 0,   3, 0, 8,   3, 0, 8, $10, 6     ; b0c2: 40 10 00... ...
    dfb   0,   0, 0                                                   ; b0d1: 00 00 00    ...
lb0d4
    dfb   6,   0,   4, $42,   0,   0,   0, $20, $44, 1, $10, $0d, $50 ; b0d4: 06 00 04... ...
    dfb $17, $60, $0a, $60, $0c, $68, $41, $18,   2, 0,   8,   0, $20 ; b0e1: 17 60 0a... ...
    dfb $30,   0, $14, $40,   0,   4                                  ; b0ee: 30 00 14... ...
lb0f4
    dfb $30,   0, 0, $20, $10, 4, 0,   0, 0, 0,   0, 2, $20, $0c, 0   ; b0f4: 30 00 00... ...
    dfb   0, $69, 0,   0, $3d, 1, 0, $56, 0, 0, $66, 0, $40, $0e, 4   ; b103: 00 69 00... ...
    dfb $40, $11, 0,   0, $40, 0, 0,   0, 2, 0,   3, 0, $20,   1, 4   ; b112: 40 11 00... ...
    dfb   0, $20, 0                                                   ; b121: 00 20 00    ...
lb124
    dfb   2,   4,   0,   0, $20, $40, 1, $21, 4,   9, $10, 0, $10     ; b124: 02 04 00... ...
    dfb $14, $24, $20, $20,   8, $12, 0,   8, 2, $0a, $21, 0,   0     ; b131: 14 24 20... ...
    dfb $10, $40,   4,   0,   9, $40                                  ; b13e: 10 40 04... ...
lb144
    dfb $10, $20, 0,   0,   0, 0,   0, 2, 4, 8,   8, 2, $20, $48, 0   ; b144: 10 20 00... ...
    dfb   0,   1, 0,   0, $21, 1, $20, 2, 2, 0, $42, 0, $10,   1, 0   ; b153: 00 01 00... ...
    dfb $40, $10, 0, $50,   8, 2,   0, 0, 0, 0,   1, 4, $20,   0, 0   ; b162: 40 10 00... ...
    dfb $48,   0, 4                                                   ; b171: 48 00 04    ...
lb174
    dfb 0,   0, 2, $10, $20, 4, 1, 1, 0, $40, 4, 0, 8, $10, $41, 0    ; b174: 00 00 02... ...
    dfb 0, $20, 1,   1, $10, 0, 0, 8, 2,   2, 4, 0, 0, $10,   1, 0    ; b184: 00 20 01... ...
lb194
    dfb 0, 0,   0, $10,   0,   1, 0, $22, 0, 8, 8, 0, 0, 0, 4, $20    ; b194: 00 00 00... ...
    dfb 0, 0, $40,   0,   1,   8, 4,   0, 0, 0, 2, 8, 8, 0, 0,   1    ; b1a4: 00 00 40... ...
    dfb 0, 0, $40,   0, $10, $10, 0, $20, 0, 0, 0, 0, 1, 8, 0,   0    ; b1b4: 00 00 40... ...
lb1c4
    dfb $78                                                           ; b1c4: 78          .
lb1c5
    dfb 0, $4c, 1, $7c, 1, $7e, 3, $37, 7, $33, 6, $33, 6, $7b        ; b1c5: 00 4c 01... ...
    dfb 6, $7f, 7, $7e, 3, $7f, 7, $7b, 6,   1, 4,   0                ; b1d3: 06 7f 07... ...
lb1df
    dfb $0f, $40, $19, $40, $1f, $60, $3f, $70, $76, $30, $66, $30    ; b1df: 0f 40 19... ...
    dfb $66, $30, $6f, $70, $7f, $60, $3f, $70, $7f, $30, $6f, $10    ; b1eb: 66 30 6f... ...
    dfb $40                                                           ; b1f7: 40          .
lb1f8
    dfb $3f, $12, $0c, $12, $2d, $2d, $12, $0c, $70                   ; b1f8: 3f 12 0c... ...
lb201
    dfb 7, $20, 2, $40, 1, $20, 2, $50, 5, $50, 5, $20, 2, $40, 1     ; b201: 07 20 02... ...
lb210
    dfb 4, 4, $0e, $1f, $15, $11                                      ; b210: 04 04 0e... ...
lb216
    dfb $40, 0, $40, 0, $60, 1, $70, 3, $50, 2, $10, 2                ; b216: 40 00 40... ...
lb222
    dfb 7, $0c, $3e, $0c, 7                                           ; b222: 07 0c 3e... ...
lb227
    dfb $70,   0, $40,   1, $60,   7, $40,   1, $70,   0, $7c, $7f    ; b227: 70 00 40... ...
    dfb   3, $78,   3,   0, $70, $1f,   0, $60, $7f, $0f, $60, $7f    ; b233: 03 78 03... ...
    dfb $7f, $60, $63,   7, $60, $31,   0, $70, $1f,   0, $78,   3    ; b23f: 7f 60 63... ...
    dfb   0, $7c,   0,   0, $1e,   0,   0, $7f,   7,   0, $40, $7f    ; b24b: 00 7c 00... ...
    dfb $3f,   0,   0, $3f,   0,   0,   0, $7e,   7,   0,   0, $7c    ; b257: 3f 00 00... ...
    dfb $7f,   1,   0, $7c, $7f, $0f,   0, $3c, $78,   0,   0, $1c    ; b263: 7f 01 00... ...
    dfb $0c,   0,   0, $7e,   7,   0,   0, $3f,   0,   0, $40, $0f    ; b26f: 0c 00 00... ...
    dfb   0,   0, $60,   3,   0,   0, $70, $7f,   0,   0              ; b27b: 00 00 60... ...
create_params
    dfb 7                                                             ; b285: 07          .   ; Parameter count
    da pathname                                                       ; b286: 80 02       ..  ; Pathname
    dfb $c3                                                           ; b288: c3          C   ; Access
    dfb 6                                                             ; b289: 06          .   ; File type
    da 0                                                              ; b28a: 00 00       ..  ; Aux type
    dfb 1                                                             ; b28c: 01          .   ; Storage type
    da 0                                                              ; b28d: 00 00       ..  ; Creation date
    da 0                                                              ; b28f: 00 00       ..  ; Creation time
open_params
    dfb 3                                                             ; b291: 03          .   ; Parameter count
    da pathname                                                       ; b292: 80 02       ..  ; Pathname
    da io_buffer                                                      ; b294: 00 1c       ..  ; I/O buffer (1024 bytes)
; $b296 referenced 2 times by $8600, $8625
open_ref
    dfb 0                                                             ; b296: 00          .   ; Reference number (returned)
read_params
    dfb 4                                                             ; b297: 04          .   ; Parameter count
; $b298 referenced 1 time by $8628
read_ref
    dfb 0                                                             ; b298: 00          .   ; Reference number
; $b299 referenced 2 times by $857a, $85ae
lb299
lb29a equ lb299+1
    da data_buffer                                                    ; b299: 23 8c       ..  ; Data buffer
; $b29a referenced 2 times by $857f, $85b3
; $b29b referenced 2 times by $8584, $85b8
lb29b
lb29c equ lb29b+1
    da $ffff                                                          ; b29b: ff ff       ..  ; Request count
; $b29c referenced 2 times by $8589, $85bd
    da 0                                                              ; b29d: 00 00       ..  ; Transfer count (returned)
write_params
    dfb 4                                                             ; b29f: 04          .   ; Parameter count
; $b2a0 referenced 1 time by $8603
write_ref
    dfb 0                                                             ; b2a0: 00          .   ; Reference number
; $b2a1 referenced 2 times by $8563, $8594
lb2a1
lb2a2 equ lb2a1+1
    da data_buffer                                                    ; b2a1: 23 8c       ..  ; Data buffer
; $b2a2 referenced 2 times by $8568, $8599
; $b2a3 referenced 2 times by $856d, $859e
lb2a3
lb2a4 equ lb2a3+1
    da $1b5a                                                          ; b2a3: 5a 1b       ..  ; Request count
; $b2a4 referenced 2 times by $8572, $85a3
    da 0                                                              ; b2a5: 00 00       ..  ; Transfer count (returned)
close_params
    dfb 1                                                             ; b2a7: 01          .   ; Parameter count
; $b2a8 referenced 2 times by $8606, $862b
close_ref
    dfb 0                                                             ; b2a8: 00          .   ; Reference number
; A table of 11 bytes, indexed by Y (0 to 10), read at $765f, and written at $7676
; $b2a9 referenced 8 times by $70d1, $7172, $75fd, $7603, $7609, $765f, $7676, $767e
lb2a9
    dfb 0                                                             ; b2a9: 00          .
; A table of 3 bytes, indexed by Y (0 to 2), read at $6ad6 and $6b07
; $b2aa referenced 6 times by $6ac2, $6ad6, $6b07, $717c, $774a, $774d
lb2aa
    dfb 0                                                             ; b2aa: 00          .
; $b2ab referenced 4 times by $6ac5, $717f, $7754, $7757
lb2ab
    dfb 0                                                             ; b2ab: 00          .
; $b2ac referenced 4 times by $6ac8, $7182, $775e, $7761
lb2ac
    dfb 0                                                             ; b2ac: 00          .
; $b2ad referenced 16 times by $661d, $66f1, $68de, $69b7, $6a35, $6e2b, $6e94, $6eb6, $6f12, $72b0, $72c1, $74ba, $74e8, $7540, $7594, $76a2
lb2ad
    dfb 0                                                             ; b2ad: 00          .
; $b2ae referenced 8 times by $6f36, $7177, $7292, $72ab, $744d, $74ad, $7696, $769b
lb2ae
    dfb 0                                                             ; b2ae: 00          .
; A table of 5 bytes, indexed by X (0 to 4), read at $76ad, and written at $6f5d, $7187 and $76b4
; $b2af referenced 6 times by $6f5d, $7187, $7193, $7597, $76ad, $76b4
lb2af
    dfb 0, 0, 0, 0, 0                                                 ; b2af: 00 00 00... ...
; A table of 12 bytes, indexed by Y (0 or 11), read at $7647
; $b2b4 referenced 3 times by $7647, $7662, $7673
lb2b4
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0                            ; b2b4: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0                                        ; b2c0: 00 00 00... ...
lb2c8
    dfb 0, 0                                                          ; b2c8: 00 00       ..
; A table of 15 bytes, indexed by X (0 to 14), written at $8687
; $b2ca referenced 5 times by $6ad9, $6b0a, $6b29, $6b2c, $8687
lb2ca
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0                   ; b2ca: 00 00 00... ...
; A table of 35 bytes, indexed by X (0 to 34), read at $8676, and written at $867d
; $b2d9 referenced 4 times by $6b43, $6b46, $8676, $867d
lb2d9
    dfb $31, $32, $33, $34, $35, $36,   0, $31, $32, $33, $34, $35    ; b2d9: 31 32 33... ...
    dfb $36,   0, $31, $32, $33, $34, $35, $36,   0, $31, $32, $33    ; b2e5: 36 00 31... ...
    dfb $34, $35, $36,   0, $31, $32, $33, $34, $35, $36,   0         ; b2f1: 34 35 36... ...
; A table of 16 bytes, indexed by X (0 to 15), read at $71ea, and written at $71f1
; $b2fc referenced 4 times by $69bc, $6a3a, $71ea, $71f1
lb2fc
    dfb $31, 0                                                        ; b2fc: 31 00       ..
; $b2fe referenced 1 time by $721f
lb2fe
    dfb $31, 0                                                        ; b2fe: 31 00       ..
; $b300 referenced 6 times by $63b5, $63ef, $8500, $8521, $8531, $8542
lb300
    dfb $31                                                           ; b300: 31          .
; $b301 referenced 1 time by $8503
lb301
    dfb $32, $33, $34, $35, $36, $37, 0                               ; b301: 32 33 34... ...
; $b308 referenced 3 times by $7518, $7523, $752d
lb308
    dfb $31, $32, $33, 0                                              ; b308: 31 32 33... ...
lb30c
    dfb $50, $45, $4e, $45, $57, $4f, $52, $4c, $44, $30, $31, 0, 0   ; b30c: 50 45 4e... ...
; $b319 referenced 1 time by $855c
lb319
    dfb $20, $20, 0                                                   ; b319: 20 20 00    ...
; A table of 6 bytes, indexed by X (0 to 5), read at $7395, written at $6152 and $71d0, and changed at $7389 and $7392
; $b31c referenced 6 times by $6152, $71d0, $7389, $7392, $7395, $81ef
lb31c
    dfb 0, 0                                                          ; b31c: 00 00       ..
; A table of 2 bytes, indexed by X (0 or 1), read at $6143, $7376 and $73a1, and written at $6159, $737e and $73a8
; $b31e referenced 8 times by $6143, $6159, $7376, $737e, $73a1, $73a8, $81e1, $827b
lb31e
    dfb 0, 0                                                          ; b31e: 00 00       ..
; A table of 2 bytes, indexed by X (0 or 1), read at $7381, written at $615e, and changed at $7386
; $b320 referenced 5 times by $615e, $7381, $7386, $8200, $8223
lb320
    dfb 0, 0                                                          ; b320: 00 00       ..
; $b322 referenced 11 times by $6f06, $6f49, $702b, $71bc, $7268, $73d3, $7468, $748d, $7781, $779b, $77bf
lb322
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b322: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b337: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b34c: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b361: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b376: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b38b: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b3a0: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b3b5: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b3ca: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b3df: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b3f4: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b409: 00 00 00... ...
    dfb 0, 0, 0, 0                                                    ; b41e: 00 00 00... ...
; $b422 referenced 17 times by $6f00, $6f46, $6fe3, $7000, $71b9, $725f, $739d, $741b, $7462, $7487, $7548, $7576, $75a0, $75be, $777c, $778d, $77b1
lb422
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b422: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b437: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b44c: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b461: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b476: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b48b: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b4a0: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b4b5: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b4ca: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b4df: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b4f4: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b509: 00 00 00... ...
    dfb 0, 0, 0, 0                                                    ; b51e: 00 00 00... ...
; $b522 referenced 38 times by $6ef8, $6f4c, $6fe6, $71bf, $72d7, $72e6, $72ed, $731d, $7323, $7328, $732c, $7331, $7354, $73b6, $73bb, $73c3, $7400, $7405, $7409, $740e, $7445, $7553, $755d, $7567, $7571, $7581, $758b, $75ab, $75b5, $75c9, $75d3, $75dd, $76ca, $770f, $7716, $7720, $772a, $83d9
lb522
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b522: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b537: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b54c: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b561: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b576: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b58b: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b5a0: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b5b5: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b5ca: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b5df: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b5f4: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b609: 00 00 00... ...
    dfb 0, 0, 0, 0                                                    ; b61e: 00 00 00... ...
; $b622 referenced 38 times by $6f4f, $7006, $71c2, $72fa, $7348, $7357, $73ca, $73e2, $73e8, $7412, $7428, $742e, $7448, $754e, $7558, $7562, $756c, $757c, $7586, $75a6, $75b0, $75c4, $75ce, $75d8, $7705, $7712, $7719, $7723, $772d, $801d, $8023, $8073, $80da, $8137, $818f, $824d, $825e, $8326
lb622
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b622: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b637: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b64c: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b661: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b676: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b68b: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b6a0: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b6b5: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b6ca: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b6df: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b6f4: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b709: 00 00 00... ...
    dfb 0, 0, 0, 0                                                    ; b71e: 00 00 00... ...
; $b722 referenced 8 times by $6188, $6f55, $71c8, $828b, $829b, $829f, $8335, $8352
lb722
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b722: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b737: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b74c: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b761: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b776: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b78b: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b7a0: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b7b5: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b7ca: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b7df: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b7f4: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b809: 00 00 00... ...
    dfb 0, 0, 0, 0                                                    ; b81e: 00 00 00... ...
; $b822 referenced 6 times by $6f52, $71c5, $735a, $7368, $770a, $835d
lb822
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b822: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b837: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b84c: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b861: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b876: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b88b: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b8a0: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b8b5: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b8ca: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b8df: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b8f4: 00 00 00... ...
    dfb 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ; b909: 00 00 00... ...
    dfb 0, 0, 0, 0                                                    ; b91e: 00 00 00... ...
pydis_end

    err ladb0 & $ff - $b0
    err ladbf & $ff - $bf
    err ladda & $ff - $da
    err lade9 & $ff - $e9
    err lae04 & $ff - $04
    err lae05 & $ff - $05
    err lae24 & $ff - $24
    err lae25 & $ff - $25
    err lae26 & $ff - $26
    err lae54 & $ff - $54
    err lae55 & $ff - $55
    err lae74 & $ff - $74
    err lae75 & $ff - $75
    err lae76 & $ff - $76
    err laea4 & $ff - $a4
    err laea5 & $ff - $a5
    err laec4 & $ff - $c4
    err laec5 & $ff - $c5
    err laec6 & $ff - $c6
    err laef4 & $ff - $f4
    err laef5 & $ff - $f5
    err laf14 & $ff - $14
    err laf15 & $ff - $15
    err laf16 & $ff - $16
    err laf44 & $ff - $44
    err laf45 & $ff - $45
    err laf64 & $ff - $64
    err laf65 & $ff - $65
    err laf66 & $ff - $66
    err laf94 & $ff - $94
    err laf95 & $ff - $95
    err lafb4 & $ff - $b4
    err lafb5 & $ff - $b5
    err lafb6 & $ff - $b6
    err lafe4 & $ff - $e4
    err lafe5 & $ff - $e5
    err lb004 & $ff - $04
    err lb005 & $ff - $05
    err lb006 & $ff - $06
    err lb034 & $ff - $34
    err lb035 & $ff - $35
    err lb054 & $ff - $54
    err lb055 & $ff - $55
    err lb056 & $ff - $56
    err lb084 & $ff - $84
    err lb0a4 & $ff - $a4
    err lb0d4 & $ff - $d4
    err lb0f4 & $ff - $f4
    err lb124 & $ff - $24
    err lb144 & $ff - $44
    err lb174 & $ff - $74
    err lb194 & $ff - $94
    err lb1c4 & $ff - $c4
    err lb1c5 & $ff - $c5
    err lb1df & $ff - $df
    err lb1f8 & $ff - $f8
    err lb201 & $ff - $01
    err lb210 & $ff - $10
    err lb216 & $ff - $16
    err lb222 & $ff - $22
    err lb227 & $ff - $27
    err lb30c & $ff - $0c
    err ladb0 & $ffff / $0100 - $ad
    err ladbf & $ffff / $0100 - $ad
    err ladda & $ffff / $0100 - $ad
    err lade9 & $ffff / $0100 - $ad
    err lae04 & $ffff / $0100 - $ae
    err lae05 & $ffff / $0100 - $ae
    err lae24 & $ffff / $0100 - $ae
    err lae25 & $ffff / $0100 - $ae
    err lae26 & $ffff / $0100 - $ae
    err lae54 & $ffff / $0100 - $ae
    err lae55 & $ffff / $0100 - $ae
    err lae74 & $ffff / $0100 - $ae
    err lae75 & $ffff / $0100 - $ae
    err lae76 & $ffff / $0100 - $ae
    err laea4 & $ffff / $0100 - $ae
    err laea5 & $ffff / $0100 - $ae
    err laec4 & $ffff / $0100 - $ae
    err laec5 & $ffff / $0100 - $ae
    err laec6 & $ffff / $0100 - $ae
    err laef4 & $ffff / $0100 - $ae
    err laef5 & $ffff / $0100 - $ae
    err laf14 & $ffff / $0100 - $af
    err laf15 & $ffff / $0100 - $af
    err laf16 & $ffff / $0100 - $af
    err laf44 & $ffff / $0100 - $af
    err laf45 & $ffff / $0100 - $af
    err laf64 & $ffff / $0100 - $af
    err laf65 & $ffff / $0100 - $af
    err laf66 & $ffff / $0100 - $af
    err laf94 & $ffff / $0100 - $af
    err laf95 & $ffff / $0100 - $af
    err lafb4 & $ffff / $0100 - $af
    err lafb5 & $ffff / $0100 - $af
    err lafb6 & $ffff / $0100 - $af
    err lafe4 & $ffff / $0100 - $af
    err lafe5 & $ffff / $0100 - $af
    err lb004 & $ffff / $0100 - $b0
    err lb005 & $ffff / $0100 - $b0
    err lb006 & $ffff / $0100 - $b0
    err lb034 & $ffff / $0100 - $b0
    err lb035 & $ffff / $0100 - $b0
    err lb054 & $ffff / $0100 - $b0
    err lb055 & $ffff / $0100 - $b0
    err lb056 & $ffff / $0100 - $b0
    err lb084 & $ffff / $0100 - $b0
    err lb0a4 & $ffff / $0100 - $b0
    err lb0d4 & $ffff / $0100 - $b0
    err lb0f4 & $ffff / $0100 - $b0
    err lb124 & $ffff / $0100 - $b1
    err lb144 & $ffff / $0100 - $b1
    err lb174 & $ffff / $0100 - $b1
    err lb194 & $ffff / $0100 - $b1
    err lb1c4 & $ffff / $0100 - $b1
    err lb1c5 & $ffff / $0100 - $b1
    err lb1df & $ffff / $0100 - $b1
    err lb1f8 & $ffff / $0100 - $b1
    err lb201 & $ffff / $0100 - $b2
    err lb210 & $ffff / $0100 - $b2
    err lb216 & $ffff / $0100 - $b2
    err lb222 & $ffff / $0100 - $b2
    err lb227 & $ffff / $0100 - $b2
    err lb30c & $ffff / $0100 - $b3
    err close_params - $b2a7
    err create_params - $b285
    err data_buffer - $8c23
    err io_buffer - $1c00
    err open_params - $b291
    err pathname - $0280
    err quit_params - $6678
    err read_params - $b297
    err write_params - $b29f

; Label references by decreasing frequency:
;     tempBlock+1:             137
;     tempBlock+2:             130
;     tempBlock+10:             92
;     tempBlock+11:             89
;     textOut:                  87
;     zScreenCol:               50
;     tempBlock+3:              43
;     tempBlock+5:              40
;     zWorldPtr:                39
;     lb522:                    38
;     lb622:                    38
;     tempBlock+6:              34
;     lffff:                    33
;     tempBlock+4:              32
;     tempBlock+15:             29
;     audioFrame:               28
;     tempBlock+14:             28
;     tempBlock+17:             27
;     tempBlock+8:              27
;     tempBlock+16:             25
;     playerShipY:              24
;     bufferDraw:               22
;     zVramH:                   22
;     drawPresent:              21
;     lab63:                    21
;     lac23:                    21
;     tempBlock+7:              19
;     lastInput:                18
;     l7f9c:                    17
;     lb422:                    17
;     tempBlock+18:             17
;     drawClearScreen:          16
;     l7f9d:                    16
;     lb2ad:                    16
;     updateHUD:                16
;     zWorldPtr+1:              16
;     playerShipX:              14
;     KBDSTRB:                  13
;     tempBlock:                13
;     audioExplFrame:           12
;     zEnemyCol:                12
;     Bit1Mask:                 11
;     lb322:                    11
;     serviceAudio:             11
;     tempBlock+13:             11
;     tempBlock+19:             11
;     Bit7Mask:                 10
;     bufferInsert:             10
;     zCollision:               10
;     Bit2Mask:                  9
;     tempBlock+12:              9
;     tempBlock+9:               9
;     terrainOrigin:             9
;     Bit8Mask:                  8
;     MLI:                       8
;     activePlayer:              8
;     drawSprite:                8
;     gameMode:                  8
;     inputCheckForInput:        8
;     lb2a9:                     8
;     lb2ae:                     8
;     lb31e:                     8
;     lb722:                     8
;     pathname:                  8
;     playNote:                  8
;     tempBlock+20:              8
;     backLayer:                 7
;     c6d9c:                     7
;     gameWorldFlag:             7
;     playerDead:                7
;     audioMask:                 6
;     enemyHitType:              6
;     gameWorldMove:             6
;     lb2aa:                     6
;     lb2af:                     6
;     lb300:                     6
;     lb31c:                     6
;     lb822:                     6
;     nextStage:                 6
;     textBigPrint:              6
;     Bit3Mask:                  5
;     fireCoolDown:              5
;     gameKillEnemy:             5
;     lb2ca:                     5
;     lb320:                     5
;     stopScrolling:             5
;     Bit8432Mask:               4
;     KBD:                       4
;     bulletIndex:               4
;     c612d:                     4
;     c735a:                     4
;     c750b:                     4
;     c834e:                     4
;     dangerTickCount:           4
;     dangerTickIdx:             4
;     gameStatsToPlayer:         4
;     laabb:                     4
;     lb2ab:                     4
;     lb2ac:                     4
;     lb2d9:                     4
;     lb2fc:                     4
;     pause:                     4
;     return_12:                 4
;     return_13:                 4
;     uiMainMenu:                4
;     victory:                   4
;     Bit4Mask:                  3
;     Bit5Mask:                  3
;     VARPNT:                    3
;     c6167:                     3
;     c6195:                     3
;     c6c3b:                     3
;     c6dd5:                     3
;     c731d:                     3
;     c73fe:                     3
;     c76ec:                     3
;     c7730:                     3
;     c840a:                     3
;     drawEnemies:               3
;     drawPlotXY:                3
;     editLoop:                  3
;     enemyHit:                  3
;     flipFlop:                  3
;     gameAddScore:              3
;     gameUpdateDangerBar:       3
;     inputReadJoystick:         3
;     lb2b4:                     3
;     lb308:                     3
;     monsterCnt:                3
;     numPlayers:                3
;     pathPos:                   3
;     return_20:                 3
;     return_23:                 3
;     return_24:                 3
;     return_8:                  3
;     setFont:                   3
;     tempBlock+21:              3
;     terrainShow:               3
;     textBCDtoSZ:               3
;     uiFileLoadSave:            3
;     uiShowEditLabels:          3
;     uiUpdateGameHud:           3
;     Bit12Mask:                 2
;     Bit34Mask:                 2
;     Bit6Mask:                  2
;     PADDL0:                    2
;     c6093:                     2
;     c60b1:                     2
;     c60bf:                     2
;     c6105:                     2
;     c628e:                     2
;     c6297:                     2
;     c637b:                     2
;     c63a5:                     2
;     c649a:                     2
;     c64c4:                     2
;     c64d3:                     2
;     c64dd:                     2
;     c64ec:                     2
;     c6616:                     2
;     c666a:                     2
;     c670d:                     2
;     c6939:                     2
;     c6d20:                     2
;     c6e0a:                     2
;     c6e42:                     2
;     c70d1:                     2
;     c710b:                     2
;     c711d:                     2
;     c7240:                     2
;     c7334:                     2
;     c7395:                     2
;     c73ab:                     2
;     c7917:                     2
;     c79a9:                     2
;     c7a0a:                     2
;     c7c21:                     2
;     c7f14:                     2
;     c7f82:                     2
;     c8036:                     2
;     c80d6:                     2
;     c8263:                     2
;     c8277:                     2
;     c82f9:                     2
;     c8318:                     2
;     c83d9:                     2
;     c841a:                     2
;     c842f:                     2
;     c84c1:                     2
;     c852f:                     2
;     close_ref:                 2
;     drawInvertVisibleScreen:   2
;     drawPlayer:                2
;     editLoadStage:             2
;     editPreSetEnemy:           2
;     gameFindStage:             2
;     gamePlay:                  2
;     gamePlayerCollision:       2
;     inFlight:                  2
;     l671e:                     2
;     lace5:                     2
;     lacef:                     2
;     lad6d:                     2
;     lad83:                     2
;     lad87:                     2
;     lad95:                     2
;     lad97:                     2
;     lb299:                     2
;     lb29a:                     2
;     lb29b:                     2
;     lb29c:                     2
;     lb2a1:                     2
;     lb2a2:                     2
;     lb2a3:                     2
;     lb2a4:                     2
;     loadFile:                  2
;     open_ref:                  2
;     return_10:                 2
;     return_16:                 2
;     return_22:                 2
;     saveFile:                  2
;     setHighScoreFileNames:     2
;     sub_c8540:                 2
;     terrainDrawLeftColumn:     2
;     terrainDrawRightColumn:    2
;     uiGetUserText:             2
;     uiHandleOptions:           2
;     uiShowHighScores:          2
;     BUTN0:                     1
;     BUTN1:                     1
;     Bit76Mask:                 1
;     Bit8765Mask:               1
;     PADDL1:                    1
;     PTRIG:                     1
;     PWREDUP:                   1
;     SPKR:                      1
;     TXTPAGE1:                  1
;     TXTPAGE2:                  1
;     c600a:                     1
;     c601f:                     1
;     c6037:                     1
;     c603e:                     1
;     c6045:                     1
;     c6050:                     1
;     c605b:                     1
;     c6062:                     1
;     c609c:                     1
;     c60ab:                     1
;     c60b9:                     1
;     c60c8:                     1
;     c60d1:                     1
;     c60da:                     1
;     c60f6:                     1
;     c6107:                     1
;     c611a:                     1
;     c612f:                     1
;     c614d:                     1
;     c6169:                     1
;     c61af:                     1
;     c61b1:                     1
;     c61c5:                     1
;     c61cf:                     1
;     c61dd:                     1
;     c61f6:                     1
;     c61f9:                     1
;     c61fb:                     1
;     c6214:                     1
;     c6217:                     1
;     c6219:                     1
;     c6226:                     1
;     c6228:                     1
;     c6235:                     1
;     c6237:                     1
;     c6240:                     1
;     c6247:                     1
;     c6261:                     1
;     c6288:                     1
;     c6296:                     1
;     c62bb:                     1
;     c62c6:                     1
;     c62f6:                     1
;     c6322:                     1
;     c634e:                     1
;     c6378:                     1
;     c6393:                     1
;     c63be:                     1
;     c63c6:                     1
;     c63de:                     1
;     c63ea:                     1
;     c643f:                     1
;     c6448:                     1
;     c6473:                     1
;     c6488:                     1
;     c6506:                     1
;     c6510:                     1
;     c6524:                     1
;     c65ed:                     1
;     c6603:                     1
;     c6630:                     1
;     c6639:                     1
;     c663e:                     1
;     c6648:                     1
;     c6654:                     1
;     c6664:                     1
;     c6668:                     1
;     c666f:                     1
;     c66ee:                     1
;     c66f1:                     1
;     c671d:                     1
;     c6901:                     1
;     c691c:                     1
;     c6943:                     1
;     c6995:                     1
;     c69a8:                     1
;     c6a2d:                     1
;     c6a3d:                     1
;     c6aa3:                     1
;     c6ab6:                     1
;     c6ace:                     1
;     c6ae6:                     1
;     c6aea:                     1
;     c6aee:                     1
;     c6af5:                     1
;     c6afd:                     1
;     c6b73:                     1
;     c6c03:                     1
;     c6c2e:                     1
;     c6c68:                     1
;     c6c8e:                     1
;     c6ce9:                     1
;     c6cf9:                     1
;     c6d05:                     1
;     c6d0a:                     1
;     c6d61:                     1
;     c6d74:                     1
;     c6d8b:                     1
;     c6de1:                     1
;     c6dee:                     1
;     c6dfd:                     1
;     c6e1b:                     1
;     c6e52:                     1
;     c6e5a:                     1
;     c6e64:                     1
;     c6e6c:                     1
;     c6e7b:                     1
;     c6e83:                     1
;     c6e92:                     1
;     c6e9c:                     1
;     c6eae:                     1
;     c6ebd:                     1
;     c6ecf:                     1
;     c6ed8:                     1
;     c6ee0:                     1
;     c6eeb:                     1
;     c6f1a:                     1
;     c6f21:                     1
;     c6f9e:                     1
;     c6fd5:                     1
;     c6ff9:                     1
;     c701d:                     1
;     c703e:                     1
;     c7050:                     1
;     c7068:                     1
;     c7085:                     1
;     c70a6:                     1
;     c70d7:                     1
;     c7115:                     1
;     c7129:                     1
;     c714f:                     1
;     c7167:                     1
;     c71f4:                     1
;     c7268:                     1
;     c7271:                     1
;     c7299:                     1
;     c729b:                     1
;     c72c1:                     1
;     c72d7:                     1
;     c72f0:                     1
;     c7322:                     1
;     c7348:                     1
;     c7357:                     1
;     c7368:                     1
;     c736b:                     1
;     c7374:                     1
;     c7376:                     1
;     c738e:                     1
;     c73a6:                     1
;     c73bf:                     1
;     c73ef:                     1
;     c7409:                     1
;     c7412:                     1
;     c745e:                     1
;     c7477:                     1
;     c7482:                     1
;     c749f:                     1
;     c74c9:                     1
;     c74d4:                     1
;     c74dd:                     1
;     c74f7:                     1
;     c7502:                     1
;     c7512:                     1
;     c7528:                     1
;     c752b:                     1
;     c7530:                     1
;     c7548:                     1
;     c7576:                     1
;     c7590:                     1
;     c75a0:                     1
;     c75ba:                     1
;     c75ec:                     1
;     c7633:                     1
;     c7647:                     1
;     c765d:                     1
;     c7671:                     1
;     c76a2:                     1
;     c76b7:                     1
;     c76c8:                     1
;     c76df:                     1
;     c76e3:                     1
;     c76ea:                     1
;     c76f1:                     1
;     c7744:                     1
;     c7746:                     1
;     c7765:                     1
;     c7789:                     1
;     c77a9:                     1
;     c77cd:                     1
;     c77da:                     1
;     c7816:                     1
;     c7832:                     1
;     c7867:                     1
;     c7883:                     1
;     c78aa:                     1
;     c78d9:                     1
;     c78fd:                     1
;     c7936:                     1
;     c793c:                     1
;     c796b:                     1
;     c798f:                     1
;     c79c8:                     1
;     c79f7:                     1
;     c7e3b:                     1
;     c7f36:                     1
;     c7faf:                     1
;     c7ffb:                     1
;     c800d:                     1
;     c8018:                     1
;     c8040:                     1
;     c804e:                     1
;     c8092:                     1
;     c80ab:                     1
;     c80e9:                     1
;     c8104:                     1
;     c8106:                     1
;     c811a:                     1
;     c8133:                     1
;     c8144:                     1
;     c815c:                     1
;     c815e:                     1
;     c8172:                     1
;     c818b:                     1
;     c81b2:                     1
;     c81b4:                     1
;     c81c6:                     1
;     c81dc:                     1
;     c81e6:                     1
;     c81eb:                     1
;     c8208:                     1
;     c821b:                     1
;     c822b:                     1
;     c823c:                     1
;     c8269:                     1
;     c8280:                     1
;     c8290:                     1
;     c82a4:                     1
;     c82d4:                     1
;     c82dc:                     1
;     c82e0:                     1
;     c82ef:                     1
;     c82f7:                     1
;     c8312:                     1
;     c8314:                     1
;     c8320:                     1
;     c8332:                     1
;     c8362:                     1
;     c8371:                     1
;     c8397:                     1
;     c83a9:                     1
;     c83c5:                     1
;     c83c7:                     1
;     c83c9:                     1
;     c83ec:                     1
;     c83f9:                     1
;     c83fe:                     1
;     c8407:                     1
;     c8446:                     1
;     c844d:                     1
;     c8470:                     1
;     c8481:                     1
;     c84ab:                     1
;     c84cd:                     1
;     c8516:                     1
;     c8529:                     1
;     c852c:                     1
;     c855a:                     1
;     c85d3:                     1
;     c8600:                     1
;     c8625:                     1
;     c866c:                     1
;     c8680:                     1
;     c868d:                     1
;     drawBombs:                 1
;     drawBullets:               1
;     drawClearRows:             1
;     drawExplosions:            1
;     drawMissile:               1
;     drawMonster:               1
;     drawNuke:                  1
;     drawRadar:                 1
;     editDrawCursor:            1
;     editGameWorldLeft:         1
;     editGameWorldRight:        1
;     editHandleKeys:            1
;     editInit:                  1
;     editSetMissile:            1
;     editSetRadar:              1
;     editSetTerrainBottom:      1
;     editSetTerrainTop:         1
;     gameAI:                    1
;     gameCheckStage:            1
;     gameInit:                  1
;     gameLevelInit:             1
;     gameMonsterAI:             1
;     gameNextPlayer:            1
;     gamePlaceShip:             1
;     gamePlayerToStats:         1
;     gameShowPlayer:            1
;     gameWinSequence:           1
;     inputEdit:                 1
;     inputGame:                 1
;     l2000:                     1
;     l202c:                     1
;     l2054:                     1
;     l2084:                     1
;     l20ac:                     1
;     l20d4:                     1
;     l2100:                     1
;     l2104:                     1
;     l212c:                     1
;     l2154:                     1
;     l2184:                     1
;     l21ac:                     1
;     l21d4:                     1
;     l2200:                     1
;     l2204:                     1
;     l222c:                     1
;     l2254:                     1
;     l2284:                     1
;     l22ac:                     1
;     l22d4:                     1
;     l2300:                     1
;     l2304:                     1
;     l232c:                     1
;     l2354:                     1
;     l2384:                     1
;     l23ac:                     1
;     l2400:                     1
;     l242c:                     1
;     l2454:                     1
;     l2484:                     1
;     l24ac:                     1
;     l24d4:                     1
;     l2500:                     1
;     l2504:                     1
;     l252c:                     1
;     l2554:                     1
;     l2584:                     1
;     l25ac:                     1
;     l25d4:                     1
;     l2600:                     1
;     l2604:                     1
;     l262c:                     1
;     l2654:                     1
;     l2684:                     1
;     l26ac:                     1
;     l26d4:                     1
;     l2700:                     1
;     l2704:                     1
;     l272c:                     1
;     l2754:                     1
;     l2784:                     1
;     l27ac:                     1
;     l2800:                     1
;     l282c:                     1
;     l2854:                     1
;     l2884:                     1
;     l28ac:                     1
;     l28d4:                     1
;     l2900:                     1
;     l2904:                     1
;     l292c:                     1
;     l2954:                     1
;     l2984:                     1
;     l29ac:                     1
;     l29d4:                     1
;     l2a00:                     1
;     l2a04:                     1
;     l2a2c:                     1
;     l2a54:                     1
;     l2a84:                     1
;     l2aac:                     1
;     l2ad4:                     1
;     l2b00:                     1
;     l2b04:                     1
;     l2b2c:                     1
;     l2b54:                     1
;     l2b84:                     1
;     l2bac:                     1
;     l2c00:                     1
;     l2c2c:                     1
;     l2c54:                     1
;     l2c84:                     1
;     l2cac:                     1
;     l2cd4:                     1
;     l2d00:                     1
;     l2d04:                     1
;     l2d2c:                     1
;     l2d54:                     1
;     l2d84:                     1
;     l2dac:                     1
;     l2dd4:                     1
;     l2e00:                     1
;     l2e04:                     1
;     l2e2c:                     1
;     l2e54:                     1
;     l2e84:                     1
;     l2eac:                     1
;     l2ed4:                     1
;     l2f00:                     1
;     l2f04:                     1
;     l2f2c:                     1
;     l2f54:                     1
;     l2f84:                     1
;     l2fac:                     1
;     l3000:                     1
;     l302c:                     1
;     l3054:                     1
;     l3084:                     1
;     l30ac:                     1
;     l30d4:                     1
;     l3100:                     1
;     l3104:                     1
;     l312c:                     1
;     l3154:                     1
;     l3184:                     1
;     l31ac:                     1
;     l31d4:                     1
;     l3200:                     1
;     l3204:                     1
;     l322c:                     1
;     l3254:                     1
;     l3284:                     1
;     l32ac:                     1
;     l32d4:                     1
;     l3300:                     1
;     l3304:                     1
;     l332c:                     1
;     l3354:                     1
;     l3384:                     1
;     l33ac:                     1
;     l3400:                     1
;     l342c:                     1
;     l3454:                     1
;     l3484:                     1
;     l34ac:                     1
;     l34d4:                     1
;     l3500:                     1
;     l3504:                     1
;     l352c:                     1
;     l3554:                     1
;     l3584:                     1
;     l35ac:                     1
;     l35d4:                     1
;     l3600:                     1
;     l3604:                     1
;     l362c:                     1
;     l3654:                     1
;     l3684:                     1
;     l36ac:                     1
;     l36d4:                     1
;     l3700:                     1
;     l3704:                     1
;     l372c:                     1
;     l3754:                     1
;     l3784:                     1
;     l37ac:                     1
;     l3800:                     1
;     l382c:                     1
;     l3854:                     1
;     l3884:                     1
;     l38ac:                     1
;     l38d4:                     1
;     l3900:                     1
;     l3904:                     1
;     l392c:                     1
;     l3954:                     1
;     l3984:                     1
;     l39ac:                     1
;     l39d4:                     1
;     l3a00:                     1
;     l3a04:                     1
;     l3a2c:                     1
;     l3a54:                     1
;     l3a84:                     1
;     l3aac:                     1
;     l3ad4:                     1
;     l3b00:                     1
;     l3b04:                     1
;     l3b2c:                     1
;     l3b54:                     1
;     l3b84:                     1
;     l3bac:                     1
;     l3c00:                     1
;     l3c2c:                     1
;     l3c54:                     1
;     l3c84:                     1
;     l3cac:                     1
;     l3cd4:                     1
;     l3d00:                     1
;     l3d04:                     1
;     l3d2c:                     1
;     l3d54:                     1
;     l3d84:                     1
;     l3dac:                     1
;     l3dd4:                     1
;     l3e00:                     1
;     l3e04:                     1
;     l3e2c:                     1
;     l3e54:                     1
;     l3e84:                     1
;     l3eac:                     1
;     l3ed4:                     1
;     l3f00:                     1
;     l3f04:                     1
;     l3f2c:                     1
;     l3f54:                     1
;     l3f84:                     1
;     l3fac:                     1
;     l402c:                     1
;     l4054:                     1
;     l4084:                     1
;     l40ac:                     1
;     l40d4:                     1
;     l4100:                     1
;     l4104:                     1
;     l412c:                     1
;     l4154:                     1
;     l4184:                     1
;     l41ac:                     1
;     l41d4:                     1
;     l4200:                     1
;     l4204:                     1
;     l422c:                     1
;     l4254:                     1
;     l4284:                     1
;     l42ac:                     1
;     l42d4:                     1
;     l4300:                     1
;     l4304:                     1
;     l432c:                     1
;     l4354:                     1
;     l4384:                     1
;     l43ac:                     1
;     l4400:                     1
;     l442c:                     1
;     l4454:                     1
;     l4484:                     1
;     l44ac:                     1
;     l44d4:                     1
;     l4500:                     1
;     l4504:                     1
;     l452c:                     1
;     l4554:                     1
;     l4584:                     1
;     l45ac:                     1
;     l45d4:                     1
;     l4600:                     1
;     l4604:                     1
;     l462c:                     1
;     l4654:                     1
;     l4684:                     1
;     l46ac:                     1
;     l46d4:                     1
;     l4700:                     1
;     l4704:                     1
;     l472c:                     1
;     l4754:                     1
;     l4784:                     1
;     l47ac:                     1
;     l4800:                     1
;     l482c:                     1
;     l4854:                     1
;     l4884:                     1
;     l48ac:                     1
;     l48d4:                     1
;     l4900:                     1
;     l4904:                     1
;     l492c:                     1
;     l4954:                     1
;     l4984:                     1
;     l49ac:                     1
;     l49d4:                     1
;     l4a00:                     1
;     l4a04:                     1
;     l4a2c:                     1
;     l4a54:                     1
;     l4a84:                     1
;     l4aac:                     1
;     l4ad4:                     1
;     l4b00:                     1
;     l4b04:                     1
;     l4b2c:                     1
;     l4b54:                     1
;     l4b84:                     1
;     l4bac:                     1
;     l4c00:                     1
;     l4c2c:                     1
;     l4c54:                     1
;     l4c84:                     1
;     l4cac:                     1
;     l4cd4:                     1
;     l4d00:                     1
;     l4d04:                     1
;     l4d2c:                     1
;     l4d54:                     1
;     l4d84:                     1
;     l4dac:                     1
;     l4dd4:                     1
;     l4e00:                     1
;     l4e04:                     1
;     l4e2c:                     1
;     l4e54:                     1
;     l4e84:                     1
;     l4eac:                     1
;     l4ed4:                     1
;     l4f00:                     1
;     l4f04:                     1
;     l4f2c:                     1
;     l4f54:                     1
;     l4f84:                     1
;     l4fac:                     1
;     l5000:                     1
;     l502c:                     1
;     l5054:                     1
;     l5084:                     1
;     l50ac:                     1
;     l50d4:                     1
;     l5100:                     1
;     l5104:                     1
;     l512c:                     1
;     l5154:                     1
;     l5184:                     1
;     l51ac:                     1
;     l51d4:                     1
;     l5200:                     1
;     l5204:                     1
;     l522c:                     1
;     l5254:                     1
;     l5284:                     1
;     l52ac:                     1
;     l52d4:                     1
;     l5300:                     1
;     l5304:                     1
;     l532c:                     1
;     l5354:                     1
;     l5384:                     1
;     l53ac:                     1
;     l5400:                     1
;     l542c:                     1
;     l5454:                     1
;     l5484:                     1
;     l54ac:                     1
;     l54d4:                     1
;     l5500:                     1
;     l5504:                     1
;     l552c:                     1
;     l5554:                     1
;     l5584:                     1
;     l55ac:                     1
;     l55d4:                     1
;     l5600:                     1
;     l5604:                     1
;     l562c:                     1
;     l5654:                     1
;     l5684:                     1
;     l56ac:                     1
;     l56d4:                     1
;     l5700:                     1
;     l5704:                     1
;     l572c:                     1
;     l5754:                     1
;     l5784:                     1
;     l57ac:                     1
;     l5800:                     1
;     l582c:                     1
;     l5854:                     1
;     l5884:                     1
;     l58ac:                     1
;     l58d4:                     1
;     l5900:                     1
;     l5904:                     1
;     l592c:                     1
;     l5954:                     1
;     l5984:                     1
;     l59ac:                     1
;     l59d4:                     1
;     l5a00:                     1
;     l5a04:                     1
;     l5a2c:                     1
;     l5a54:                     1
;     l5a84:                     1
;     l5aac:                     1
;     l5ad4:                     1
;     l5b00:                     1
;     l5b04:                     1
;     l5b2c:                     1
;     l5b54:                     1
;     l5b84:                     1
;     l5bac:                     1
;     l5c00:                     1
;     l5c2c:                     1
;     l5c54:                     1
;     l5c84:                     1
;     l5cac:                     1
;     l5cd4:                     1
;     l5d00:                     1
;     l5d04:                     1
;     l5d2c:                     1
;     l5d54:                     1
;     l5d84:                     1
;     l5dac:                     1
;     l5dd4:                     1
;     l5e00:                     1
;     l5e04:                     1
;     l5e2c:                     1
;     l5e54:                     1
;     l5e84:                     1
;     l5eac:                     1
;     l5ed4:                     1
;     l5f00:                     1
;     l5f04:                     1
;     l5f2c:                     1
;     l5f54:                     1
;     l5f84:                     1
;     l5fac:                     1
;     l6720:                     1
;     l6721:                     1
;     l6fb7:                     1
;     l6fb8:                     1
;     l77f7:                     1
;     l77f8:                     1
;     l7810:                     1
;     l7811:                     1
;     l7829:                     1
;     l782a:                     1
;     l7848:                     1
;     l7849:                     1
;     l7861:                     1
;     l7862:                     1
;     l787a:                     1
;     l787b:                     1
;     l7896:                     1
;     l7897:                     1
;     l78c3:                     1
;     l78c4:                     1
;     l78c6:                     1
;     l78c7:                     1
;     l78f2:                     1
;     l78f3:                     1
;     l78f5:                     1
;     l78f6:                     1
;     l7911:                     1
;     l7912:                     1
;     l7930:                     1
;     l7931:                     1
;     l7933:                     1
;     l7934:                     1
;     l7955:                     1
;     l7956:                     1
;     l7958:                     1
;     l7959:                     1
;     l7984:                     1
;     l7985:                     1
;     l7987:                     1
;     l7988:                     1
;     l79a3:                     1
;     l79a4:                     1
;     l79c2:                     1
;     l79c3:                     1
;     l79c5:                     1
;     l79c6:                     1
;     l79e1:                     1
;     l79e2:                     1
;     l79e4:                     1
;     l79e5:                     1
;     l7f66:                     1
;     l7f67:                     1
;     l7f69:                     1
;     l7f6a:                     1
;     l7fa1:                     1
;     l7fa2:                     1
;     l7fa4:                     1
;     l7fa5:                     1
;     l82fa:                     1
;     l82fb:                     1
;     l82fd:                     1
;     l82fe:                     1
;     l8464:                     1
;     l8465:                     1
;     l8c19:                     1
;     lace3:                     1
;     lacea:                     1
;     lacf4:                     1
;     lacf9:                     1
;     lad19:                     1
;     lad39:                     1
;     lad41:                     1
;     lad49:                     1
;     lad4d:                     1
;     lad51:                     1
;     lad55:                     1
;     lad59:                     1
;     lad5d:                     1
;     lad5f:                     1
;     lad61:                     1
;     lad65:                     1
;     lad67:                     1
;     lad69:                     1
;     lad6b:                     1
;     lad6f:                     1
;     lad72:                     1
;     lad75:                     1
;     lad78:                     1
;     lad7b:                     1
;     lad7d:                     1
;     lad7f:                     1
;     lad80:                     1
;     lad81:                     1
;     lad8b:                     1
;     lad8f:                     1
;     lad9f:                     1
;     ladac:                     1
;     lb2fe:                     1
;     lb301:                     1
;     lb319:                     1
;     loadHighScores:            1
;     loadWorld:                 1
;     logo_picture:              1
;     loop_c606b:                1
;     loop_c6070:                1
;     loop_c608a:                1
;     loop_c608f:                1
;     loop_c6143:                1
;     loop_c6290:                1
;     loop_c64d1:                1
;     loop_c671f:                1
;     loop_c687a:                1
;     loop_c6926:                1
;     loop_c6ad4:                1
;     loop_c6ad6:                1
;     loop_c6ae0:                1
;     loop_c6b07:                1
;     loop_c6b23:                1
;     loop_c6b29:                1
;     loop_c6b43:                1
;     loop_c6b6b:                1
;     loop_c6c27:                1
;     loop_c6c32:                1
;     loop_c6d8e:                1
;     loop_c6ddf:                1
;     loop_c6f46:                1
;     loop_c6f5d:                1
;     loop_c7006:                1
;     loop_c7046:                1
;     loop_c705e:                1
;     loop_c70c2:                1
;     loop_c70e0:                1
;     loop_c7109:                1
;     loop_c7187:                1
;     loop_c71b9:                1
;     loop_c71d0:                1
;     loop_c71ea:                1
;     loop_c723e:                1
;     loop_c725f:                1
;     loop_c73d3:                1
;     loop_c73e2:                1
;     loop_c73f4:                1
;     loop_c741b:                1
;     loop_c7428:                1
;     loop_c74c1:                1
;     loop_c74ef:                1
;     loop_c762b:                1
;     loop_c765f:                1
;     loop_c7673:                1
;     loop_c768f:                1
;     loop_c76aa:                1
;     loop_c77fd:                1
;     loop_c784e:                1
;     loop_c78fe:                1
;     loop_c7990:                1
;     loop_c7f52:                1
;     loop_c7f9b:                1
;     loop_c81e1:                1
;     loop_c824b:                1
;     loop_c828b:                1
;     loop_c8326:                1
;     loop_c835d:                1
;     loop_c848a:                1
;     loop_c84fe:                1
;     loop_c8527:                1
;     loop_c85c7:                1
;     loop_c85e5:                1
;     loop_c8642:                1
;     loop_c864d:                1
;     loop_c8662:                1
;     loop_c8676:                1
;     loop_c8687:                1
;     loop_c8693:                1
;     main:                      1
;     mainGameSetup:             1
;     moveHorz:                  1
;     moveVert:                  1
;     pydis_start:               1
;     read_ref:                  1
;     return_1:                  1
;     return_11:                 1
;     return_14:                 1
;     return_15:                 1
;     return_17:                 1
;     return_18:                 1
;     return_19:                 1
;     return_2:                  1
;     return_21:                 1
;     return_3:                  1
;     return_4:                  1
;     return_5:                  1
;     return_6:                  1
;     return_7:                  1
;     return_9:                  1
;     saveHighScores:            1
;     saveWorld:                 1
;     setWorldFileName:          1
;     sub_c8535:                 1
;     sub_c8552:                 1
;     toHex:                     1
;     uiCheckHighScore:          1
;     uiGetHighScoreName:        1
;     uiInsertHighScoreRow:      1
;     uiShowEditHelp:            1
;     uiShowGameLabels:          1
;     uiTitleScreen:             1
;     uiTrainerMode:             1
;     uiWinScreen:               1
;     uiWriteName:               1
;     write_ref:                 1

; Automatically generated labels:
;     c600a
;     c601f
;     c6037
;     c603e
;     c6045
;     c6050
;     c605b
;     c6062
;     c6093
;     c609c
;     c60ab
;     c60b1
;     c60b9
;     c60bf
;     c60c8
;     c60d1
;     c60da
;     c60f6
;     c6105
;     c6107
;     c611a
;     c612d
;     c612f
;     c614d
;     c6167
;     c6169
;     c6195
;     c61af
;     c61b1
;     c61c5
;     c61cf
;     c61dd
;     c61f6
;     c61f9
;     c61fb
;     c6214
;     c6217
;     c6219
;     c6226
;     c6228
;     c6235
;     c6237
;     c6240
;     c6247
;     c6261
;     c6288
;     c628e
;     c6296
;     c6297
;     c62bb
;     c62c6
;     c62f6
;     c6322
;     c634e
;     c6378
;     c637b
;     c6393
;     c63a5
;     c63be
;     c63c6
;     c63de
;     c63ea
;     c643f
;     c6448
;     c6473
;     c6488
;     c649a
;     c64c4
;     c64d3
;     c64dd
;     c64ec
;     c6506
;     c6510
;     c6524
;     c65ed
;     c6603
;     c6616
;     c6630
;     c6639
;     c663e
;     c6642
;     c6648
;     c664c
;     c6654
;     c6658
;     c6664
;     c6668
;     c666a
;     c666f
;     c66ee
;     c66f1
;     c670d
;     c671d
;     c6901
;     c691c
;     c6939
;     c6943
;     c6995
;     c69a8
;     c6a2d
;     c6a3d
;     c6aa3
;     c6ab6
;     c6ace
;     c6ae6
;     c6aea
;     c6aee
;     c6af5
;     c6afd
;     c6b73
;     c6c03
;     c6c2e
;     c6c3b
;     c6c68
;     c6c8e
;     c6ce9
;     c6cf9
;     c6d05
;     c6d0a
;     c6d20
;     c6d61
;     c6d74
;     c6d8b
;     c6d9c
;     c6dd5
;     c6de1
;     c6dee
;     c6dfd
;     c6e0a
;     c6e1b
;     c6e42
;     c6e46
;     c6e52
;     c6e5a
;     c6e64
;     c6e6c
;     c6e7b
;     c6e83
;     c6e92
;     c6e9c
;     c6eae
;     c6ebd
;     c6ecf
;     c6ed8
;     c6ee0
;     c6eeb
;     c6f1a
;     c6f21
;     c6f9e
;     c6fb6
;     c6fd5
;     c6ff9
;     c701d
;     c703e
;     c7050
;     c7068
;     c7085
;     c70a6
;     c70d1
;     c70d7
;     c710b
;     c7115
;     c711d
;     c7129
;     c714f
;     c7167
;     c71f4
;     c7240
;     c7268
;     c7271
;     c7299
;     c729b
;     c72c1
;     c72d7
;     c72f0
;     c731d
;     c7322
;     c7334
;     c7348
;     c7357
;     c735a
;     c7368
;     c736b
;     c7374
;     c7376
;     c738e
;     c7395
;     c73a6
;     c73ab
;     c73bf
;     c73ef
;     c73fe
;     c7409
;     c7412
;     c745e
;     c7477
;     c7482
;     c749f
;     c74c9
;     c74d4
;     c74dd
;     c74f7
;     c7502
;     c750b
;     c7512
;     c7528
;     c752b
;     c7530
;     c7548
;     c7576
;     c7590
;     c75a0
;     c75ba
;     c75ec
;     c7633
;     c7647
;     c765d
;     c7671
;     c76a2
;     c76b7
;     c76c8
;     c76df
;     c76e3
;     c76ea
;     c76ec
;     c76f1
;     c7730
;     c7744
;     c7746
;     c7765
;     c7789
;     c77a9
;     c77cd
;     c77da
;     c77f6
;     c780f
;     c7816
;     c7828
;     c7832
;     c7847
;     c7860
;     c7867
;     c7879
;     c7883
;     c7895
;     c78aa
;     c78c2
;     c78c5
;     c78d9
;     c78f1
;     c78f4
;     c78fd
;     c7910
;     c7917
;     c792f
;     c7932
;     c7936
;     c793c
;     c7954
;     c7957
;     c796b
;     c7983
;     c7986
;     c798f
;     c79a2
;     c79a9
;     c79c1
;     c79c4
;     c79c8
;     c79e0
;     c79e3
;     c79f7
;     c7a0a
;     c7c21
;     c7e3b
;     c7f14
;     c7f36
;     c7f65
;     c7f68
;     c7f82
;     c7fa0
;     c7fa3
;     c7faf
;     c7ffb
;     c800d
;     c8018
;     c8036
;     c8040
;     c804e
;     c8092
;     c80ab
;     c80d6
;     c80e9
;     c8104
;     c8106
;     c811a
;     c8133
;     c8144
;     c815c
;     c815e
;     c8172
;     c818b
;     c81b2
;     c81b4
;     c81c6
;     c81dc
;     c81e6
;     c81eb
;     c8208
;     c821b
;     c822b
;     c823c
;     c8263
;     c8269
;     c8277
;     c8280
;     c8290
;     c82a4
;     c82d4
;     c82dc
;     c82e0
;     c82ef
;     c82f7
;     c82f9
;     c82fc
;     c8312
;     c8314
;     c8318
;     c8320
;     c8332
;     c834e
;     c8362
;     c8371
;     c8397
;     c83a9
;     c83c5
;     c83c7
;     c83c9
;     c83d9
;     c83ec
;     c83f9
;     c83fe
;     c8407
;     c840a
;     c841a
;     c842f
;     c8446
;     c844d
;     c8463
;     c8470
;     c8481
;     c84ab
;     c84c1
;     c84cd
;     c8516
;     c8529
;     c852c
;     c852f
;     c855a
;     c85d3
;     c8600
;     c8625
;     c866c
;     c8680
;     c868d
;     l2000
;     l202c
;     l2054
;     l2084
;     l20ac
;     l20d4
;     l2100
;     l2104
;     l212c
;     l2154
;     l2184
;     l21ac
;     l21d4
;     l2200
;     l2204
;     l222c
;     l2254
;     l2284
;     l22ac
;     l22d4
;     l2300
;     l2304
;     l232c
;     l2354
;     l2384
;     l23ac
;     l2400
;     l242c
;     l2454
;     l2484
;     l24ac
;     l24d4
;     l2500
;     l2504
;     l252c
;     l2554
;     l2584
;     l25ac
;     l25d4
;     l2600
;     l2604
;     l262c
;     l2654
;     l2684
;     l26ac
;     l26d4
;     l2700
;     l2704
;     l272c
;     l2754
;     l2784
;     l27ac
;     l2800
;     l282c
;     l2854
;     l2884
;     l28ac
;     l28d4
;     l2900
;     l2904
;     l292c
;     l2954
;     l2984
;     l29ac
;     l29d4
;     l2a00
;     l2a04
;     l2a2c
;     l2a54
;     l2a84
;     l2aac
;     l2ad4
;     l2b00
;     l2b04
;     l2b2c
;     l2b54
;     l2b84
;     l2bac
;     l2c00
;     l2c2c
;     l2c54
;     l2c84
;     l2cac
;     l2cd4
;     l2d00
;     l2d04
;     l2d2c
;     l2d54
;     l2d84
;     l2dac
;     l2dd4
;     l2e00
;     l2e04
;     l2e2c
;     l2e54
;     l2e84
;     l2eac
;     l2ed4
;     l2f00
;     l2f04
;     l2f2c
;     l2f54
;     l2f84
;     l2fac
;     l3000
;     l302c
;     l3054
;     l3084
;     l30ac
;     l30d4
;     l3100
;     l3104
;     l312c
;     l3154
;     l3184
;     l31ac
;     l31d4
;     l3200
;     l3204
;     l322c
;     l3254
;     l3284
;     l32ac
;     l32d4
;     l3300
;     l3304
;     l332c
;     l3354
;     l3384
;     l33ac
;     l3400
;     l342c
;     l3454
;     l3484
;     l34ac
;     l34d4
;     l3500
;     l3504
;     l352c
;     l3554
;     l3584
;     l35ac
;     l35d4
;     l3600
;     l3604
;     l362c
;     l3654
;     l3684
;     l36ac
;     l36d4
;     l3700
;     l3704
;     l372c
;     l3754
;     l3784
;     l37ac
;     l3800
;     l382c
;     l3854
;     l3884
;     l38ac
;     l38d4
;     l3900
;     l3904
;     l392c
;     l3954
;     l3984
;     l39ac
;     l39d4
;     l3a00
;     l3a04
;     l3a2c
;     l3a54
;     l3a84
;     l3aac
;     l3ad4
;     l3b00
;     l3b04
;     l3b2c
;     l3b54
;     l3b84
;     l3bac
;     l3c00
;     l3c2c
;     l3c54
;     l3c84
;     l3cac
;     l3cd4
;     l3d00
;     l3d04
;     l3d2c
;     l3d54
;     l3d84
;     l3dac
;     l3dd4
;     l3e00
;     l3e04
;     l3e2c
;     l3e54
;     l3e84
;     l3eac
;     l3ed4
;     l3f00
;     l3f04
;     l3f2c
;     l3f54
;     l3f84
;     l3fac
;     l402c
;     l4054
;     l4084
;     l40ac
;     l40d4
;     l4100
;     l4104
;     l412c
;     l4154
;     l4184
;     l41ac
;     l41d4
;     l4200
;     l4204
;     l422c
;     l4254
;     l4284
;     l42ac
;     l42d4
;     l4300
;     l4304
;     l432c
;     l4354
;     l4384
;     l43ac
;     l4400
;     l442c
;     l4454
;     l4484
;     l44ac
;     l44d4
;     l4500
;     l4504
;     l452c
;     l4554
;     l4584
;     l45ac
;     l45d4
;     l4600
;     l4604
;     l462c
;     l4654
;     l4684
;     l46ac
;     l46d4
;     l4700
;     l4704
;     l472c
;     l4754
;     l4784
;     l47ac
;     l4800
;     l482c
;     l4854
;     l4884
;     l48ac
;     l48d4
;     l4900
;     l4904
;     l492c
;     l4954
;     l4984
;     l49ac
;     l49d4
;     l4a00
;     l4a04
;     l4a2c
;     l4a54
;     l4a84
;     l4aac
;     l4ad4
;     l4b00
;     l4b04
;     l4b2c
;     l4b54
;     l4b84
;     l4bac
;     l4c00
;     l4c2c
;     l4c54
;     l4c84
;     l4cac
;     l4cd4
;     l4d00
;     l4d04
;     l4d2c
;     l4d54
;     l4d84
;     l4dac
;     l4dd4
;     l4e00
;     l4e04
;     l4e2c
;     l4e54
;     l4e84
;     l4eac
;     l4ed4
;     l4f00
;     l4f04
;     l4f2c
;     l4f54
;     l4f84
;     l4fac
;     l5000
;     l502c
;     l5054
;     l5084
;     l50ac
;     l50d4
;     l5100
;     l5104
;     l512c
;     l5154
;     l5184
;     l51ac
;     l51d4
;     l5200
;     l5204
;     l522c
;     l5254
;     l5284
;     l52ac
;     l52d4
;     l5300
;     l5304
;     l532c
;     l5354
;     l5384
;     l53ac
;     l5400
;     l542c
;     l5454
;     l5484
;     l54ac
;     l54d4
;     l5500
;     l5504
;     l552c
;     l5554
;     l5584
;     l55ac
;     l55d4
;     l5600
;     l5604
;     l562c
;     l5654
;     l5684
;     l56ac
;     l56d4
;     l5700
;     l5704
;     l572c
;     l5754
;     l5784
;     l57ac
;     l5800
;     l582c
;     l5854
;     l5884
;     l58ac
;     l58d4
;     l5900
;     l5904
;     l592c
;     l5954
;     l5984
;     l59ac
;     l59d4
;     l5a00
;     l5a04
;     l5a2c
;     l5a54
;     l5a84
;     l5aac
;     l5ad4
;     l5b00
;     l5b04
;     l5b2c
;     l5b54
;     l5b84
;     l5bac
;     l5c00
;     l5c2c
;     l5c54
;     l5c84
;     l5cac
;     l5cd4
;     l5d00
;     l5d04
;     l5d2c
;     l5d54
;     l5d84
;     l5dac
;     l5dd4
;     l5e00
;     l5e04
;     l5e2c
;     l5e54
;     l5e84
;     l5eac
;     l5ed4
;     l5f00
;     l5f04
;     l5f2c
;     l5f54
;     l5f84
;     l5fac
;     l671e
;     l6720
;     l6721
;     l6fb7
;     l6fb8
;     l77f7
;     l77f8
;     l7810
;     l7811
;     l7829
;     l782a
;     l7848
;     l7849
;     l7861
;     l7862
;     l787a
;     l787b
;     l7896
;     l7897
;     l78c3
;     l78c4
;     l78c6
;     l78c7
;     l78f2
;     l78f3
;     l78f5
;     l78f6
;     l7911
;     l7912
;     l7930
;     l7931
;     l7933
;     l7934
;     l7955
;     l7956
;     l7958
;     l7959
;     l7984
;     l7985
;     l7987
;     l7988
;     l79a3
;     l79a4
;     l79c2
;     l79c3
;     l79c5
;     l79c6
;     l79e1
;     l79e2
;     l79e4
;     l79e5
;     l7f66
;     l7f67
;     l7f69
;     l7f6a
;     l7f9c
;     l7f9d
;     l7fa1
;     l7fa2
;     l7fa4
;     l7fa5
;     l82fa
;     l82fb
;     l82fd
;     l82fe
;     l8464
;     l8465
;     l8c19
;     laabb
;     lab63
;     lac23
;     lace3
;     lace5
;     lacea
;     lacef
;     lacf4
;     lacf9
;     lad19
;     lad39
;     lad41
;     lad49
;     lad4d
;     lad51
;     lad55
;     lad59
;     lad5d
;     lad5f
;     lad61
;     lad65
;     lad67
;     lad69
;     lad6b
;     lad6d
;     lad6f
;     lad72
;     lad75
;     lad78
;     lad7b
;     lad7d
;     lad7f
;     lad80
;     lad81
;     lad83
;     lad87
;     lad8b
;     lad8f
;     lad95
;     lad97
;     lad9f
;     ladac
;     ladb0
;     ladbf
;     ladda
;     lade9
;     lae04
;     lae05
;     lae24
;     lae25
;     lae26
;     lae54
;     lae55
;     lae74
;     lae75
;     lae76
;     laea4
;     laea5
;     laec4
;     laec5
;     laec6
;     laef4
;     laef5
;     laf14
;     laf15
;     laf16
;     laf44
;     laf45
;     laf64
;     laf65
;     laf66
;     laf94
;     laf95
;     lafb4
;     lafb5
;     lafb6
;     lafe4
;     lafe5
;     lb004
;     lb005
;     lb006
;     lb034
;     lb035
;     lb054
;     lb055
;     lb056
;     lb084
;     lb0a4
;     lb0d4
;     lb0f4
;     lb124
;     lb144
;     lb174
;     lb194
;     lb1c4
;     lb1c5
;     lb1df
;     lb1f8
;     lb201
;     lb210
;     lb216
;     lb222
;     lb227
;     lb299
;     lb29a
;     lb29b
;     lb29c
;     lb2a1
;     lb2a2
;     lb2a3
;     lb2a4
;     lb2a9
;     lb2aa
;     lb2ab
;     lb2ac
;     lb2ad
;     lb2ae
;     lb2af
;     lb2b4
;     lb2c8
;     lb2ca
;     lb2d9
;     lb2fc
;     lb2fe
;     lb300
;     lb301
;     lb308
;     lb30c
;     lb319
;     lb31c
;     lb31e
;     lb320
;     lb322
;     lb422
;     lb522
;     lb622
;     lb722
;     lb822
;     lffff
;     loop_c606b
;     loop_c6070
;     loop_c608a
;     loop_c608f
;     loop_c6143
;     loop_c6290
;     loop_c64d1
;     loop_c671f
;     loop_c687a
;     loop_c6926
;     loop_c6ad4
;     loop_c6ad6
;     loop_c6ae0
;     loop_c6b07
;     loop_c6b23
;     loop_c6b29
;     loop_c6b43
;     loop_c6b6b
;     loop_c6c27
;     loop_c6c32
;     loop_c6d8e
;     loop_c6ddf
;     loop_c6f46
;     loop_c6f5d
;     loop_c7006
;     loop_c7046
;     loop_c705e
;     loop_c70c2
;     loop_c70e0
;     loop_c7109
;     loop_c7187
;     loop_c71b9
;     loop_c71d0
;     loop_c71ea
;     loop_c723e
;     loop_c725f
;     loop_c73d3
;     loop_c73e2
;     loop_c73f4
;     loop_c741b
;     loop_c7428
;     loop_c74c1
;     loop_c74ef
;     loop_c762b
;     loop_c765f
;     loop_c7673
;     loop_c768f
;     loop_c76aa
;     loop_c77fd
;     loop_c784e
;     loop_c78fe
;     loop_c7990
;     loop_c7f52
;     loop_c7f9b
;     loop_c81e1
;     loop_c824b
;     loop_c828b
;     loop_c8326
;     loop_c835d
;     loop_c848a
;     loop_c84fe
;     loop_c8527
;     loop_c85c7
;     loop_c85e5
;     loop_c8642
;     loop_c864d
;     loop_c8662
;     loop_c8676
;     loop_c8687
;     loop_c8693
;     return_1
;     return_10
;     return_11
;     return_12
;     return_13
;     return_14
;     return_15
;     return_16
;     return_17
;     return_18
;     return_19
;     return_2
;     return_20
;     return_21
;     return_22
;     return_23
;     return_24
;     return_3
;     return_4
;     return_5
;     return_6
;     return_7
;     return_8
;     return_9
;     sub_c8535
;     sub_c8540
;     sub_c8552

; Stats:
;
;     Total size (Code + Data) = 31010 bytes
;     Code                     = 9840 bytes (32%)
;     Data                     = 21170 bytes (68%)
;
;     Number of instructions   = 4564
;     Number of data bytes     = 21062 bytes
;     Number of data words     = 44 bytes
;     Number of string bytes   = 64 bytes
;     Number of strings        = 8
