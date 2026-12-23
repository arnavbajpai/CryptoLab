# CryptoLab
A Cryptographic library in Python supporting Symmetric and Asymmetric Encryption algorithms, MAC and Digital Signature constructions along with some Quantum-Safe Encryption Schemes. 

## Layout

~~~text
pyproject.toml

src/
  educrypto/
    __init__.py          Your library package (This is where you implement the features)

attacks/
  README.md              Your attack script
~~~

## Setup

We recommend you use a virtual environment for python to minimalize conflict with your global python environment.

1) Setting up virtual environment

~~~bash
python3 -m venv .venv
~~~

2) Activate virtual environment
  
~~~bash
source .venv/bin/activate
~~~

On Windows, activate with:

~~~powershell
.venv\Scripts\activate
~~~

3) Install the library in edit mode (so that changes get reflected immediately)

~~~bash
python -m pip install -e '.[test]'
~~~
