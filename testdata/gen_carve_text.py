#!/usr/bin/env python3
"""Imagem sem sistema de arquivos com formatos de texto (HTML, XML, SVG, EML, MBOX, VCF,
ICS) para medir o carving de texto: out/carve_text.img e out/carve_text.truth
("offset tamanho sha256 nome"). Cada arquivo começa num cluster de 4 KiB, o resto do
último cluster fica zerado (como os sistemas de arquivos gravam) e entre os arquivos há
clusters de lixo aleatório."""
import hashlib
import mailbox
import os
import random
import sys
from email.message import EmailMessage

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
os.makedirs(out, exist_ok=True)
rng = random.Random(7)


def mail(i):
    m = EmailMessage()
    m["From"] = f"Remetente {i} <r{i}@exemplo.com.br>"
    m["To"] = "destino@exemplo.com.br"
    m["Subject"] = f"Relatório nº {i} — ação"
    m["Date"] = "Mon, 14 Dec 2026 10:00:00 -0300"
    m["Message-ID"] = f"<{i}@exemplo.com.br>"
    m.set_content(("Olá, segue o relatório com acentuação: ção, ã, é.\n" * (20 + i * 7)))
    return m


files = {}
files["pagina.html"] = ("<!DOCTYPE html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\"><title>Página</title></head>\n<body>\n"
                        + "".join(f"<p>Parágrafo {i} com acentuação: São Paulo, ação.</p>\n" for i in range(300))
                        + "</body>\n</html>\n").encode()
files["antiga.htm"] = ("<HTML><HEAD><TITLE>x</TITLE></HEAD><BODY>" + "texto " * 2000 + "</BODY></HTML>").encode("latin-1")
files["dados.xml"] = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<catalogo>\n"
                      + "".join(f"  <item id=\"{i}\"><nome>Produto {i} — maçã</nome></item>\n" for i in range(500))
                      + "</catalogo>\n").encode()
files["desenho.svg"] = ("<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"100\">\n"
                        + "".join(f"<circle cx=\"{i}\" cy=\"{i}\" r=\"3\"/>\n" for i in range(100)) + "</svg>").encode()
files["mensagem.eml"] = bytes(mail(1))
files["outra.eml"] = b"Received: from mx.exemplo.com\r\n" + bytes(mail(2)).replace(b"\n", b"\r\n")
mb_path = os.path.join(out, "_tmp.mbox")
if os.path.exists(mb_path):
    os.remove(mb_path)
mb = mailbox.mbox(mb_path)
for i in range(3, 8):
    mb.add(mail(i))
mb.flush()
mb.close()
files["caixa.mbox"] = open(mb_path, "rb").read()
os.remove(mb_path)
files["contatos.vcf"] = "".join(
    f"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Pessoa {i}\r\nTEL:+55 11 9{i:04d}-0000\r\nEND:VCARD\r\n" for i in range(40)).encode()
files["agenda.ics"] = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//teste//pt\r\n"
                       + "".join(f"BEGIN:VEVENT\r\nUID:{i}@x\r\nDTSTART:20261215T1000{i % 60:02d}Z\r\nSUMMARY:Reunião {i}\r\nEND:VEVENT\r\n" for i in range(30))
                       + "END:VCALENDAR\r\n").encode()

CL = 4096
img = bytearray()
truth = []
for name, data in files.items():
    img += bytes(rng.getrandbits(8) for _ in range(CL * rng.randint(1, 3)))
    off = len(img)
    img += data
    img += b"\0" * ((-len(data)) % CL)
    truth.append(f"{off} {len(data)} {hashlib.sha256(data).hexdigest()} {name}")
img += bytes(rng.getrandbits(8) for _ in range(CL * 4))
open(os.path.join(out, "carve_text.img"), "wb").write(img)
open(os.path.join(out, "carve_text.truth"), "w").write("\n".join(truth) + "\n")
print(f"{len(files)} arquivos, {len(img)} bytes", file=sys.stderr)
