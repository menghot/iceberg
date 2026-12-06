/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.iceberg;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.apache.iceberg.encryption.EncryptedKey;
import org.apache.iceberg.exceptions.ValidationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Utility methods to prune unreferenced and validate referenced encryption key metadata attached
 * to a {@link TableMetadata} before a commit is applied.
 *
 * <p>Both methods operate purely on the in-memory {@link TableMetadata}; they do not require a
 * {@link org.apache.iceberg.io.FileIO} or {@link org.apache.iceberg.encryption.EncryptionManager}.
 */
public final class KeyMetadataUtil {

    private static final Logger LOG = LoggerFactory.getLogger(KeyMetadataUtil.class);

    private KeyMetadataUtil() {}

    /**
     * Removes encryption keys that are not referenced by any live snapshot (directly via a
     * snapshot's {@link Snapshot#keyId()} or transitively via the parent chain up to, but not
     * including, the table key).
     *
     * @param metadata the metadata about to be committed
     * @return the original metadata if nothing was pruned, otherwise a rebuilt metadata with the
     *     unreferenced keys removed
     */
    static TableMetadata pruneUnreferencedEncryptionKeys(TableMetadata metadata) {
        String tableKeyId = metadata.property(TableProperties.ENCRYPTION_TABLE_KEY, null);
        if (metadata.formatVersion() < 3
                || tableKeyId == null
                || tableKeyId.isBlank()
                || metadata.encryptionKeys() == null
                || metadata.encryptionKeys().isEmpty()) {
            return metadata;
        }

        Map<String, EncryptedKey> keysById = new HashMap<>();
        for (EncryptedKey key : metadata.encryptionKeys()) {
            String keyId = key.keyId();
            if (keyId == null || keyId.isBlank() || keysById.putIfAbsent(keyId, key) != null) {
                // Invalid key metadata: do not attempt to prune, let validation surface the problem.
                return metadata;
            }
        }

        Set<String> referencedKeyIds = new HashSet<>();
        Deque<String> pending = new ArrayDeque<>();
        for (Snapshot snapshot : metadata.snapshots()) {
            String keyId = snapshot.keyId();
            if (keyId != null && !keyId.isBlank() && referencedKeyIds.add(keyId)) {
                pending.addLast(keyId);
            }
        }

        while (!pending.isEmpty()) {
            EncryptedKey key = keysById.get(pending.removeFirst());
            if (key != null) {
                String parentId = key.encryptedById();
                if (parentId != null
                        && !parentId.isBlank()
                        && !parentId.equals(tableKeyId)
                        && referencedKeyIds.add(parentId)) {
                    pending.addLast(parentId);
                }
            }
        }

        TableMetadata.Builder builder = null;
        for (EncryptedKey key : metadata.encryptionKeys()) {
            if (!referencedKeyIds.contains(key.keyId())) {
                LOG.info(
                        "Pruning unreferenced encryption key {} from table metadata {}",
                        key.keyId(),
                        metadata.uuid());
                if (builder == null) {
                    builder = TableMetadata.buildFrom(metadata);
                }
                builder.removeEncryptionKey(key.keyId());
            }
        }
        return builder != null ? builder.build() : metadata;
    }

    /**
     * Validates the encryption key metadata attached to a table.
     *
     * <p>Checks that:
     *
     * <ul>
     *   <li>every {@link EncryptedKey} has a non-null, non-blank id;
     *   <li>key ids are unique;
     *   <li>every key's parent (except KEK) is present in
     *       {@link TableMetadata#encryptionKeys()};
     *   <li>every live snapshot's {@link Snapshot#keyId()} is present in
     *       {@link TableMetadata#encryptionKeys()}.
     * </ul>
     *
     * @param metadata the metadata about to be committed
     * @throws ValidationException if the encryption keys are invalid or reference a missing key
     */
    static void validateSnapshotEncryptionKeys(TableMetadata metadata) {
        String tableKeyId = metadata.property(TableProperties.ENCRYPTION_TABLE_KEY, null);
        if (metadata.formatVersion() < 3 || tableKeyId == null || tableKeyId.isBlank()) {
            return;
        }

        Set<String> keyIds = new HashSet<>();
        for (EncryptedKey key : metadata.encryptionKeys()) {
            String keyId = key.keyId();
            ValidationException.check(
                    keyId != null && !keyId.isBlank(),
                    "Invalid encryption key metadata: blank key ID");
            ValidationException.check(
                    keyIds.add(keyId),
                    "Invalid encryption key metadata: duplicate key ID %s",
                    keyId);
        }

        for (EncryptedKey key : metadata.encryptionKeys()) {
            String parentId = key.encryptedById();
            if (parentId != null && !parentId.isBlank() && !tableKeyId.equals(parentId)) {
                ValidationException.check(
                        keyIds.contains(parentId),
                        "Invalid encryption key metadata: key %s references missing parent key %s",
                        key.keyId(),
                        parentId);
            }
        }

        for (Snapshot snapshot : metadata.snapshots()) {
            String keyId = snapshot.keyId();
            if (keyId != null && !keyId.isBlank()) {
                ValidationException.check(
                        keyIds.contains(keyId),
                        "Invalid encryption key metadata: snapshot %s references missing key %s",
                        snapshot.snapshotId(),
                        keyId);
            }
        }
    }
}