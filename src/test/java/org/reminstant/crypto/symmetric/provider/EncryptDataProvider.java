package org.reminstant.crypto.symmetric.provider;

import org.junit.jupiter.params.provider.Arguments;

import java.util.stream.Stream;

public interface EncryptDataProvider {

  Stream<Arguments> provideMessagesAndKeys();

  Stream<Arguments> provideMessagesAndKeysAndIVs();

  Stream<Arguments> provideMessagesAndKeysAndIVsAndDeltas();

  Stream<Arguments> provideKeysAndIVs();

}
