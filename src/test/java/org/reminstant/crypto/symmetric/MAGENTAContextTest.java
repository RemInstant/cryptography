package org.reminstant.crypto.symmetric;

import org.reminstant.crypto.SymmetricEncryptor;
import org.reminstant.crypto.symmetric.provider.Encrypt128DataProvider;

import static org.reminstant.crypto.symmetric.provider.DataProviderOption.*;

public class MAGENTAContextTest extends AbstractContextTest {

  private static final String TEST_DIRECTORY = "src/test/resources/MAGENTAContextTest";

  MAGENTAContextTest() {
    super(new Encrypt128DataProvider(INCLUDE_128_BIT_KEYS, INCLUDE_192_BIT_KEYS, INCLUDE_256_BIT_KEYS));
  }

  @Override
  protected String getTestDirectory() {
    return TEST_DIRECTORY;
  }

  @Override
  protected SymmetricEncryptor getEncryptor(Object key) {
    if (key instanceof byte[] validKey) {
      return new MAGENTA(validKey);
    }
    throw new IllegalArgumentException("Illegal key");
  }
}