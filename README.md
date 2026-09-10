# CS4236 cryptography library

This folder is your crypto library

Every week, a new folder named "/course/weekXX/" will be create at 
https://github.com/AY2627-S1-CS4236/CS4236-Assignment-Public
In the folder you can find:

1) Feature requests.
2) Vulnerable service that uses your library.
3) Tests to verify your implementation and attack.

After finishing the implementation, zip this folder and submit to Canvas.

## Visibility

You must not publish this library to the public before the end of this course (including creating a public repo). After the semester ends, feel free to publish this library or include it in your portfolio.

## Repository ownership

You may freely modify anything in this library, such as adding more files, more features, etc.

This template repo will not receive any more update.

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
