import React, { useState, useMemo } from 'react';
import {
  SafeAreaView,
  View,
  Text,
  TextInput,
  FlatList,
  TouchableOpacity,
  StyleSheet,
  ScrollView,
  Alert,
} from 'react-native';
import catalogData from '../data/pratiche_milano_informa.json';

const PORTALS = ['Tutti', ...catalogData.app_metadata.portals];

export default function MilanoInformaApp() {
  const [search, setSearch] = useState('');
  const [selectedPortal, setSelectedPortal] = useState('Tutti');
  const [selectedComplexity, setSelectedComplexity] = useState('Tutte');

  const filteredProcedures = useMemo(() => {
    return catalogData.procedures.filter((item) => {
      const matchesSearch =
        item.titolo.toLowerCase().includes(search.toLowerCase()) ||
        item.area.toLowerCase().includes(search.toLowerCase()) ||
        item.id.toLowerCase().includes(search.toLowerCase());
      const matchesPortal =
        selectedPortal === 'Tutti' || item.portale === selectedPortal;
      const matchesComplexity =
        selectedComplexity === 'Tutte' || item.complessita === selectedComplexity;
      return matchesSearch && matchesPortal && matchesComplexity;
    });
  }, [search, selectedPortal, selectedComplexity]);

  const handleRequest = (item) => {
    Alert.alert(
      'Milano Informa — Richiesta Pratica',
      `${item.id}: ${item.titolo}\nPortale: ${item.portale}\nPacchetto: ${item.pacchetto} (€ ${item.tariffa_base.toFixed(2)})`,
      [{ text: 'Annulla', style: 'cancel' }, { text: 'Procedi al Preventivo' }]
    );
  };

  return (
    <SafeAreaView style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.brandTitle}>MILANO INFORMA</Text>
        <Text style={styles.brandSubtitle}>
          Guida alle pratiche del Comune di Milano • 54 Procedimenti
        </Text>
      </View>

      <View style={styles.searchBox}>
        <TextInput
          style={styles.searchInput}
          placeholder="Cerca CILA, OSP, GeoWorks, Eventi, TARI..."
          value={search}
          onChangeText={setSearch}
        />
      </View>

      <View style={styles.filterSection}>
        <ScrollView horizontal showsHorizontalScrollIndicator={false}>
          {PORTALS.map((portal) => (
            <TouchableOpacity
              key={portal}
              style={[
                styles.chip,
                selectedPortal === portal && styles.chipActive,
              ]}
              onPress={() => setSelectedPortal(portal)}
            >
              <Text
                style={[
                  styles.chipText,
                  selectedPortal === portal && styles.chipTextActive,
                ]}
              >
                {portal}
              </Text>
            </TouchableOpacity>
          ))}
        </ScrollView>
      </View>

      <View style={styles.complexityRow}>
        {['Tutte', 'Bassa', 'Media', 'Alta'].map((lvl) => (
          <TouchableOpacity
            key={lvl}
            style={[
              styles.compTab,
              selectedComplexity === lvl && styles.compTabActive,
            ]}
            onPress={() => setSelectedComplexity(lvl)}
          >
            <Text
              style={[
                styles.compTabText,
                selectedComplexity === lvl && styles.compTabTextActive,
              ]}
            >
              {lvl === 'Tutte' ? 'Tutte' : `Compl. ${lvl}`}
            </Text>
          </TouchableOpacity>
        ))}
      </View>

      <FlatList
        data={filteredProcedures}
        keyExtractor={(item) => item.id}
        contentContainerStyle={styles.listContent}
        renderItem={({ item }) => (
          <View style={styles.card}>
            <View style={styles.cardHeader}>
              <Text style={styles.portalTag}>{item.portale}</Text>
              <Text style={styles.complexityTag}>{item.complessita}</Text>
            </View>
            <Text style={styles.areaText}>
              {item.id} • {item.area}
            </Text>
            <Text style={styles.cardTitle}>{item.titolo}</Text>
            <Text style={styles.cardNotes}>{item.note}</Text>
            <View style={styles.cardFooter}>
              <View>
                <Text style={styles.pkgLabel}>{item.pacchetto}</Text>
                <Text style={styles.priceText}>
                  € {item.tariffa_base.toFixed(2)}
                </Text>
              </View>
              <TouchableOpacity
                style={styles.ctaButton}
                onPress={() => handleRequest(item)}
              >
                <Text style={styles.ctaText}>Seleziona</Text>
              </TouchableOpacity>
            </View>
          </View>
        )}
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#F8FAFC' },
  header: { backgroundColor: '#1B365D', padding: 18 },
  brandTitle: { color: '#FFFFFF', fontSize: 20, fontWeight: '800' },
  brandSubtitle: { color: '#CBD5E1', fontSize: 12, marginTop: 2 },
  searchBox: { padding: 12, backgroundColor: '#FFFFFF' },
  searchInput: {
    backgroundColor: '#F1F5F9',
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  filterSection: { paddingVertical: 8, paddingHorizontal: 12 },
  chip: {
    backgroundColor: '#E2E8F0',
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 16,
    marginRight: 8,
  },
  chipActive: { backgroundColor: '#1B365D' },
  chipText: { fontSize: 12, color: '#334155', fontWeight: '600' },
  chipTextActive: { color: '#FFFFFF' },
  complexityRow: {
    flexDirection: 'row',
    justifyContent: 'space-around',
    paddingHorizontal: 12,
    paddingBottom: 8,
  },
  compTab: { paddingVertical: 5, paddingHorizontal: 10, borderRadius: 6 },
  compTabActive: { backgroundColor: '#D97706' },
  compTabText: { fontSize: 12, color: '#475569', fontWeight: '600' },
  compTabTextActive: { color: '#FFFFFF' },
  listContent: { padding: 12 },
  card: {
    backgroundColor: '#FFFFFF',
    borderRadius: 10,
    padding: 14,
    marginBottom: 12,
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  cardHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    marginBottom: 6,
  },
  portalTag: { fontSize: 11, fontWeight: '700', color: '#2C5282' },
  complexityTag: { fontSize: 11, fontWeight: '700', color: '#92400E' },
  areaText: { fontSize: 11, color: '#64748B', marginBottom: 4 },
  cardTitle: { fontSize: 15, fontWeight: '700', color: '#1B365D', marginBottom: 6 },
  cardNotes: { fontSize: 13, color: '#334155', marginBottom: 10 },
  cardFooter: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    borderTopWidth: 1,
    borderTopColor: '#F1F5F9',
    paddingTop: 10,
  },
  pkgLabel: { fontSize: 11, color: '#64748B' },
  priceText: { fontSize: 16, fontWeight: '800', color: '#1B365D' },
  ctaButton: {
    backgroundColor: '#1B365D',
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 6,
  },
  ctaText: { color: '#FFFFFF', fontWeight: '700', fontSize: 13 },
});
