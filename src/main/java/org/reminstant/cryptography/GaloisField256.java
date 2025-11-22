package org.reminstant.cryptography;

import java.util.ArrayList;
import java.util.Collection;

public class GaloisField256 {

  private static final int CARDINALITY = 256;

  public record DivisionResult(
      byte quotient,
      byte remainder) {
  }

  private GaloisField256() {

  }

  public static boolean isPolynomialIrreducible(byte polynomial) {
    for (byte fieldElement = 2; fieldElement < 32; ++fieldElement) {
      if (isPolynomial8Divides(polynomial, fieldElement)) {
        return false;
      }
    }
    return true;
  }

  public static Collection<Byte> getIrreduciblePolynomials8() {
    Collection<Byte> polynomials = new ArrayList<>();
    for (byte p = 1; p != 0; ++p) {
      if (isPolynomialIrreducible(p)) {
        polynomials.add(p);
      }
    }
    return polynomials;
  }

  public static byte sum(byte a, byte b) {
    return (byte) (a ^ b);
  }

  public static byte product(byte a, byte b, byte polynomial) {
    if (!isPolynomialIrreducible(polynomial)) {
      throw new ArithmeticException("Polynomial is reducible in GF(256)");
    }
    int l = Byte.toUnsignedInt(a);
    int r = Byte.toUnsignedInt(b);
    byte res = 0;
    while (r != 0) {
      if ((r & 1) != 0) {
        res ^= (byte) l;
      }
      l <<= 1;
      r >>>= 1;
      if ((l & 0x100) != 0) {
        l ^= polynomial;
      }
    }
    return res;
  }

  public static DivisionResult division(byte a, byte b) {
    IntDivisionResult res = division((int) a, b);
    return new DivisionResult((byte) res.quotient, (byte) res.remainder);
  }

  public static byte inversion(byte a, byte polynomial) {
    if (!isPolynomialIrreducible(polynomial)) {
      throw new ArithmeticException("Polynomial is reducible in GF(256)");
    }

    ExtendedEuclidRes res = extendedEuclid(Byte.toUnsignedInt(a), 0x100 | polynomial, polynomial);
    return res.x();
  }


  public record IntDivisionResult(
      int quotient,
      int remainder) {
  }

  private record ExtendedEuclidRes(
      byte x,
      byte y) {
  }

  private static ExtendedEuclidRes extendedEuclid(int a, int b, byte polynomial) {
    if (b == 0) {
      return new ExtendedEuclidRes((byte) 0b1, (byte) 0);
    }

    IntDivisionResult divRes = division(a, b);
    ExtendedEuclidRes eucRes = extendedEuclid(b, divRes.remainder, polynomial);

    byte x = eucRes.y();
    byte y = eucRes.x();
    y = GaloisField256.sum(y, GaloisField256.product((byte) divRes.quotient, eucRes.y(), polynomial));

    return new ExtendedEuclidRes(x, y);
  }

  private static IntDivisionResult division(int a, int b) {
    if (b == 0) {
      throw new ArithmeticException("division by zero");
    }

    int quotient = 0;
    int dividendDegree = Integer.SIZE - Integer.numberOfLeadingZeros(a) - 1;
    int divisorDegree = Integer.SIZE - Integer.numberOfLeadingZeros(b) - 1;

    while (dividendDegree >= divisorDegree) {
      a ^= (b << (dividendDegree - divisorDegree));
      quotient ^= (1 << (dividendDegree - divisorDegree));
      dividendDegree = Integer.SIZE - Integer.numberOfLeadingZeros(a) - 1;
    }

    return new IntDivisionResult(quotient, a);
  }

  private static boolean isPolynomial8Divides(byte dividend, byte divisor) {
    if (divisor == 0) {
      throw new ArithmeticException("division by zero");
    }
    int dividendDegree = 8;
    int divisorDegree = Integer.SIZE - Integer.numberOfLeadingZeros(divisor) - 1;

    do {
      dividend ^= (byte) (divisor << (dividendDegree - divisorDegree));
      dividendDegree = Integer.SIZE - Integer.numberOfLeadingZeros(Byte.toUnsignedInt(dividend)) - 1;
    } while (dividendDegree >= divisorDegree);

    return dividend == 0;
  }
}
