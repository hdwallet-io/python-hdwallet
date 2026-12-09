===================
Installing HDWallet
===================

The easiest way to install ``hdwallet`` is via pip:

::

    pip install hdwallet


To install ``hdwallet`` command line interface globally, for Linux `sudo` may be required:

::

    pip install hdwallet[cli]


To use the faster, constant-time `coincurve <https://github.com/ofek/coincurve>`_ backend for SLIP10-Secp256k1 (Bitcoin, Ethereum and other secp256k1 cryptocurrencies), install the ``coincurve`` extra. Without it, ``hdwallet`` uses the pure-Python ``ecdsa`` backend:

::

    pip install hdwallet[coincurve]

.. note::

    coincurve does not provide Python 3.14 packages yet, so on Python 3.14 ``hdwallet`` uses the ``ecdsa`` backend.


After you have installed, type ``hdwallet`` to verify that it worked:

::

    hdwallet
    Usage: hdwallet [OPTIONS] COMMAND [ARGS]...

    Options:
      -v, --version  Show HDWallet version and exit
      -h, --help     Show this message and exit.

    Commands:
      dump (d)      Select Dump hdwallet keys
      dumps (ds)    Select Dumps hdwallet keys
      generate (g)  Select Generate for HDWallet
      list (l)      Select List for HDWallet information


If you want to run the latest version of the code, you can install from git:

::

    pip install git+git://github.com/hdwallet-io/python-hdwallet.git


For the versions available, see the `tags on this repository <https://github.com/hdwallet-io/python-hdwallet/tags>`_.

Development
===========

We welcome pull requests. To get started, just fork this `github repository <https://github.com/hdwallet-io/python-hdwallet>`_, clone it locally, and run:

::

    pip install -e .[cli,tests,docs]
