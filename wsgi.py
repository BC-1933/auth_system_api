#!/usr/bin/env python3

import sys
import os

# Adiciona o diretório do projeto ao path
project_home = '/home/bckeys/auth_system_api'
if project_home not in sys.path:
    sys.path = [project_home] + sys.path

# Importa a aplicação Flask
from app import app as application

if __name__ == "__main__":
    application.run()
