Security Fixes
==============


This section explains select security fixes and credits people who
have reported them.


Insufficient check of oblivious shuffles
----------------------------------------

Oblivious shuffling using Waksman networks is only implemented for
lengths that are powers of two. They can be used for any lengths,
assuming correct behaviour of the parties. In the malicious security
model, there needs to be a check enforcing this. `Vincent Ehrmanntraut
<https://github.com/data61/MP-SPDZ/pull/1825>`_ discovered that the
check in MP-SPDZ was insufficient in two ways.


Insufficient check of malicious CCD inputs
------------------------------------------

`Mahyar Karimi <https://mahykari.github.io>`_ discovered that the
malicious binary protocol with Shamir secret sharing via
:math:`\mathsf{GF}(2^{40})` would accept inputs that are not bits, but
any element of the domain. The solution to is to reveal
:math:`x\cdot(1-x)` and check whether it is zero.


Insufficient randomization of Sigma protocol preimages with GF(2^n)
-------------------------------------------------------------------

`Mahyar Karimi <https://mahykari.github.io>`_ discovered an issue in
the zero-knowledge proof of :math:`\mathsf{GF}(2^n)` cleartexts,
which was due to the different homomorphisms between lists of elements
and polynomials such that the multiplication of the polynomials
corresponds to element-wise multiplication. When using a prime modulus
domain, the lists are as long as the polynomials, and a constant list
(i.e., all elements having the same value) corresponds to a constant
polynomial (i.e., all but the lowest coefficients are zero). In this
context, is easy to generate a polynomial with increased randomness
(as required by for the Sigma protocol) in both cases by either
generating a polynomial with large enough coefficients overall, or one
with a large enough lowest coefficient. In the context of
:math:`\mathsf{GF}(2^n)`, one has to take care of the polynomial
degree being different, and of the fact the constant case requires
higher randomness in all polynomial coefficients while taking care of
the constant-element property. `This commit
<https://github.com/data61/MP-SPDZ/commit/6ea5432be9feb3c0197305c84ae9f25f843e9884>`_
makes the necessary changes, and the changes relate to the first step
in Figure 9 of `Damgård et al. <https://eprint.iacr.org/2011/535>`_


Insufficient check in SPDZ-wise replicated sharing over rings
-------------------------------------------------------------

`Nergiz Yuca <https://www.linkedin.com/in/nergiz-yuca-2104961a6>`_
discovered that the implementation of the zero check by `Abspoel et
al. <https://eprint.iacr.org/2019/1298>`_ would ignore the actual
bits, which would make the check always pass together with another
bug.


Insufficient checks in malicious replicated sharing with Beaver multiplication
------------------------------------------------------------------------------

`Yufei Duan <https://github.com/DuanYuFi>`_ discovered a protocol bug
in malicious honest-majority 3PC with Beaver multiplication where a
delayed check could be used by a malicious party to guess an input to
an earlier multiplication. The fixed protocol uses the replication to
check every opening immediately without additional rounds. Every party
receives the necessary values from one party and a hash thereof from
another. One of the parties is honest, so any deviation will be
immediately discovered.


Malicious parties are not committed to MAC key across threads and executions
----------------------------------------------------------------------------

MP-SPDZ used to read MAC key shares from a file if available and
regenerate the relevant oblivious transfer instances or homomorphic
encryptions at every run. For oblivious transfer, it even did so for
every computation thread. Sela Navot discovered that this opens the
possibility for malicious parties to generate valid shares with MAC
under different MAC keys between different threads or runs, opening
the possibility of selective failure attacks. The remedy is to only
generate OT instances or encryptions once for a fresh MAC key and then
store them on disk for future runs. This is done in
``Player-Data/<protocol>-Secrets-<parameters>-P<player>-<n_players>``.


Insufficient checks in Rep4
---------------------------

`Brüggemann and Schneider <https://eprint.iacr.org/2026/234>`_
discovered selective failure attacks in the MP-SPDZ implementation of
Rep4, which delayed consistency checks too much.


Co-ordinate MAC checks among threads and race condition in MAC checks
---------------------------------------------------------------------

`Kyster et al. <https://eprint.iacr.org/2025/789>`_ found selective
failure attacks if the result of computation in one thread would be
used in another before checking. See also "SPDZ Multi-Threaded MAC
Check" on `mpcsec.org <https://mpcsec.org>`_. A further related race
condition has been reported by Tadas Majorovas.


Remove MAC key in case of failure
---------------------------------

If a MAC check fails, the MAC key should not be used again.


Remotely caused buffer overflows
--------------------------------

MP-SPDZ generally sends length fields before data to allow the
receiver to allocate a buffer of the correct size. However, Guopeng
Lin found `instances <https://github.com/data61/MP-SPDZ/issues/1382>`_
where and adversary could send data that causes a buffer overflow on
the receiving side.


Missing shuffling check in PS mod 2^k and Brain
-----------------------------------------------

MP-SPDZ uses a class for every type of share and static variables
within these classes to indicate a protocol provides malicious
security. This variable is then used when there is a small difference
between semi-honest and malicious protocols, such as in the generic
secure shuffling protocol. The fact that this variable was incorrect
for a few share classes lead to a necessary check being skipped.


Insufficient drowning in pairwise protocols
-------------------------------------------

MP-SPDZ generates homomorphic encryption system parameters depending
on variable parameters such as how much randomness is used noise
drowning/flooding. An accidental reset to the default meant that any
larger parameter given would be ignored.


Proper accounting for random elements
-------------------------------------

When using preprocessing from files, MP-SPDZ uses the predicted number
of items to avoid using the item several times. There was an omission
in the account of random elements used in some opening protocols,
hence the potential for reuse.


Insufficient security in non-interactive zero-knowledge proofs
--------------------------------------------------------------

Sebastian Hasler pointed out that the default statistical security
parameter does not suffice in the non-interactive setting where the
adversary can try forging a proof without involving any other party.


Security bug in SPDZ2k
----------------------

Daniel Escudero has found a bug in the original SPDZ2k where only the
"payload bits" would be checked. This would lead to a high attack
probability. Sections 3.2-3.4 of the `updated
paper <https://eprint.iacr.org/2018/482>`_ describe the issue.


Skewed random bit generation
----------------------------

There was a bug in caching random bits such that every 64-th bit was
guaranteed to be zero. This was only discovered when it caused issues
with the initialization of machine learning models.


All-zero secret keys in homomorphic encryption
----------------------------------------------

An insufficient initialization and checking of homomorphic encryption
parameters lead to the generation of keys with Hamming weight 0.


Insufficient randomness in SemiBin random bit generation
--------------------------------------------------------

The usage of an intricate inheritance structure for convenience lead
to an assignment operation that would always assign zero.


Missing MAC key initialization
------------------------------

A missing initialization would lead to all MAC key shares for binary
computation being zero.
