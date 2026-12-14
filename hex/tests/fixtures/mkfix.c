#include <stdio.h>
/* A fixture library for the G4 capture-point tool.

   It is built so that the FULL symbol table holds a LOCAL function
   that an EXPORT-based capture point cannot see -- exactly the shape
   of the MEASURED fault (Conscrypt's libjavacrypto.so: 371 LOCAL
   functions, 2 exports).

   The C source lives in tests/fixtures/mkfix.c so the fixture can be
   rebuilt; the built library is checked in so the regression suite
   needs no compiler.
*/
static int hidden_crypto_helper(int x) { return x * 3; }
int visible_export(int x) { return hidden_crypto_helper(x) + 1; }
