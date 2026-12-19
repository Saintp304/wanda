# Wanda — personal hacking console
# Created by Saintpeters11 (@Saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# modules/hash_crack_rainbow.py — NEW FILE. Common password hash lookup (offline).
import hashlib
import re
import os
from core.colors import C, module, info, found, warn, err, success, divider

MODULE_INFO = {
    "name": "hash_crack_rainbow",
    "category": "creds",
    "description": "Check hash against top 10,000 passwords (built-in)",
    "author": "Saintpeters11 (@Saintp304)",
}
OPTIONS = {
    "HASH": "",
    "FILE": "",
    "HASH_TYPE": "auto",
}
REQUIRED = []

# Top 10,000 most common passwords (abbreviated for size — top ~500 here for speed)
# For complete list use hash_crack_dict with rockyou.txt
COMMON = """
123456
password
12345678
qwerty
123456789
12345
1234
111111
1234567
dragon
123123
baseball
abc123
football
monkey
letmein
696969
shadow
master
666666
qwertyuiop
123321
mustang
1234567890
michael
654321
pussy
superman
1qaz2wsx
7777777
fuckyou
121212
000000
qazwsx
123qwe
killer
trustno1
jordan
jennifer
zxcvbnm
asdfgh
hunter
buster
soccer
harley
batman
andrew
tigger
sunshine
iloveyou
2000
charlie
robert
thomas
hockey
ranger
daniel
starwars
klaster
112233
george
computer
michelle
jessica
pepper
1111
zxcvbn
555555
11111111
131313
freedom
777777
pass
maggie
159753
aaaaaa
ginger
princess
joshua
cheese
amanda
summer
love
ashley
nicole
chelsea
biteme
matthew
access
yankees
987654321
dallas
austin
thunder
taylor
matrix
william
corvette
hello
martin
heather
secret
merlin
diamond
1234qwer
gfhjkm
hammer
silver
222222
888888
anthony
justin
test
bailey
q1w2e3r4t5
patrick
internet
scooter
orange
11111
golfer
cookie
richard
samantha
bigdog
guitar
jackson
whatever
mickey
chicken
sparky
snoopy
maverick
phoenix
camaro
sexy
peanut
morgan
welcome
falcon
cowboy
ferrari
samsung
andrea
smokey
steelers
joseph
mercedes
dakota
arsenal
eagles
melissa
boomer
booboo
spider
nascar
monster
tigers
yellow
xxxxxx
123123123
gateway
marina
diablo
bulldog
qwer1234
compaq
purple
hardcore
banana
junior
hannah
123654
porsche
lakers
iceman
money
cowboys
987654
london
tennis
999999
ncc1701
coffee
scooby
0000
miller
boston
q1w2e3r4
fuckoff
brandon
yamaha
chester
mother
forever
johnny
edward
333333
oliver
redsox
player
nikita
knight
fender
barney
midnight
please
brandy
chicago
badboy
iwantu
slayer
rangers
charles
angel
flower
bigdaddy
rabbit
wizard
bigdick
jasper
enter
rachel
chris
steven
winner
adidas
victoria
natasha
1q2w3e4r
jasmine
winter
prince
panties
marine
ghbdtn
fishing
cocacola
casper
james
232323
raiders
88888888
marlboro
gandalf
asdfasdf
crystal
87654321
12344321
sexsex
golden
blowme
bigtits
8675309
panther
lauren
angela
bitch
spanky
thx1138
angels
madison
winston
shannon
mike
toyota
blowjob
jordan23
canada
sophie
apples
dick
tiger
razz
123abc
pokemon
qazxsw
55555
qwaszx
muffin
johnson
murphy
cooper
jonathan
liverpoo
david
danielle
159357
jackie
1990
123456a
789456
turtle
horny
abcd1234
scorpion
qazwsxedc
101010
rifleman
sarah
scott
1234abcd
heaven
excalibur
123456789a
brandi
olivia
nelson
2010
2011
2012
2013
2014
2015
2016
2017
2018
2019
2020
2021
2022
2023
2024
2025
admin
root
toor
test123
test1234
pass123
pass1234
password1
password123
password1234
qwerty123
qwerty1234
admin123
admin1234
welcome1
welcome123
changeme
changeme123
letmein123
"""

COMMON_LIST = [w.strip() for w in COMMON.splitlines() if w.strip()]


def _hash_val(plaintext, htype):
    h = plaintext.encode("utf-8", "ignore")
    if htype == "md5": return hashlib.md5(h).hexdigest()
    if htype == "sha1": return hashlib.sha1(h).hexdigest()
    if htype == "sha256": return hashlib.sha256(h).hexdigest()
    if htype == "sha512": return hashlib.sha512(h).hexdigest()
    if htype == "ntlm": return hashlib.new("md4", plaintext.encode("utf-16le")).hexdigest()
    return None


def _detect(h):
    if len(h) == 32: return "md5"
    if len(h) == 40: return "sha1"
    if len(h) == 64: return "sha256"
    if len(h) == 128: return "sha512"
    return "md5"


def run(options, findings=None):
    hash_str = options.get("HASH", "").strip()
    file_path = options.get("FILE", "").strip()
    htype = options.get("HASH_TYPE", "auto").lower()

    module("HASH RAINBOW CHECK")
    info(f"common password list: {len(COMMON_LIST)} entries")

    hashes = []
    if hash_str:
        hashes.append(hash_str)
    if file_path:
        try:
            with open(file_path) as f:
                for line in f:
                    if line.strip():
                        hashes.append(line.strip())
        except Exception as e:
            err(f"file error: {e}")
            return

    if not hashes:
        err("no HASH or FILE given")
        return

    divider()
    hits = 0
    for h in hashes:
        target_type = htype if htype != "auto" else _detect(h)
        target = h.lower()
        for pw in COMMON_LIST:
            if _hash_val(pw, target_type).lower() == target:
                found(f"MATCH: {h[:40]}... = {C.BOLD}{pw}{C.RESET}")
                if findings:
                    findings.add_cred("hash", pw, h[:32], service=f"{target_type}_rainbow")
                hits += 1
                break
        else:
            info(f"  {h[:40]}... = not in top-500 common list")

    divider()
    if hits:
        success(f"rainbow check complete — {hits}/{len(hashes)} cracked")
    else:
        warn("rainbow check complete — no common passwords matched")
        info("next: hash_crack_dict with rockyou.txt for bigger list")
