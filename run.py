#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sobe o QA Tester: python run.py [porta]"""
import sys

from qa_tester.server import servir

if __name__ == "__main__":
    servir(porta=int(sys.argv[1]) if len(sys.argv) > 1 else 8765)
