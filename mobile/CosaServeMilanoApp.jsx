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
  Image,
} from 'react-native';
import catalogData from '../data/pratiche_cosa_serve_milano.json';

const PORTALS = ['Tutti', ...catalogData.app_metadata.portals.map((p) => p.nome)];

export default function CosaServeMilanoApp() {
  const [search, setSearch] = useState('');
  const [selectedPortal, setSelectedPortal] = useState('Tutti');
  const [selectedComplexity, setSelectedComplexity] = useState('Tutte');

  const filteredProcedures = useMemo(() => {
    const q = search.trim().toLowerCase();
    return catalogData.procedures.filter((item) => {
      const matchesSearch =
        !q ||
        item.titolo.toLowerCase().includes(q) ||
        item.portale.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.livello_1.nomenclatura_ufficiale.toLowerCase().includes(q);
      const matchesPortal =
        selectedPortal === 'Tutti' || item.portale === selectedPortal;
      const matchesComplexity =
        selectedComplexity === 'Tutte' || item.complessita === selectedComplexity;
      return matchesSearch && matchesPortal && matchesComplexity;
    });
  }, [search, selectedPortal, selectedComplexity]);

  const handleOpenThreeLevels = (item) => {
    const l1 = item.livello_1;
    const l2 = item.livello_2;
    const l3 = item.livello_3;
    Alert.alert(
      `${item.id} — ${item.titolo}`,
      `Livello 1 (Info Free 0 €):\n${l1.nomenclatura_ufficiale}\n\n${l1.cos_e}\n\nLivello 2 (Dettaglio Procedurale):\nScheda singola ${l2.tariffa_singola_eur} € o ${l2.piano_consigliato}\nPortale: ${l2.portale_riferimento}\n\nLivello 3 (Incarico Procedurale):\nForbice solo onorario: ${l3.forbice_label}\n${l3.nota_tariffaria}\n(Esclusi diritti PagoPA/ATS/VV.F., bolli 16 €, Cassa e IVA)`,
      [
        { text: 'Chiudi', style: 'cancel' },
        { text: 'Richiedi Preventivo su Misura' },
      ]
    );
  };

  return (
    <SafeAreaView style={styles.container}>
      <View style={styles.header}>
        <Image
          source={require('../assets/aistudio/logo_f558f3f7.png')}
          style={styles.logoImage}
        />
        <View>
          <Text style={styles.brandTitle}>cosa serve Milano</Text>
          <Text style={styles.brandSubtitle}>
            54 pratiche • 11 portali • 3 livelli
          </Text>
        </View>
      </View>

      <View style={styles.searchBox}>
        <TextInput
          style={styles.searchInput}
          placeholder="Cerca pratica (#01, dehors, CILA, GeoWorks, TARI...)"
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
        {['Tutte', 'Standard', 'Complessa'].map((lvl) => (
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
              {lvl === 'Tutte'
                ? 'Tutte (54)'
                : lvl === 'Standard'
                  ? 'Standard • 19 €'
                  : 'Complessa • 39 €'}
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
              <Text style={styles.portalTag}>
                P{item.portale_num}. {item.portale}
              </Text>
              <Text style={styles.complexityTag}>
                {item.complessita} • {item.livello_2.tariffa_singola_eur} €
              </Text>
            </View>
            <Text style={styles.areaText}>
              {item.id} • Liv. 1: 0 € | Liv. 2: {item.livello_2.tariffa_singola_eur} €
            </Text>
            <Text style={styles.cardTitle}>{item.titolo}</Text>
            <Text style={styles.cardNotes} numberOfLines={3}>
              {item.livello_1.cos_e}
            </Text>
            <View style={styles.cardFooter}>
              <View style={{ flex: 1, paddingRight: 8 }}>
                <Text style={styles.pkgLabel}>Preventivo Incarico (Liv. 3)</Text>
                <Text style={styles.priceText}>{item.livello_3.forbice_label}</Text>
              </View>
              <TouchableOpacity
                style={styles.ctaButton}
                onPress={() => handleOpenThreeLevels(item)}
              >
                <Text style={styles.ctaText}>Apri 3 Livelli</Text>
              </TouchableOpacity>
            </View>
          </View>
        )}
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#EBECEF' },
  header: {
    backgroundColor: '#3A3D42',
    padding: 16,
    flexDirection: 'row',
    alignItems: 'center',
    borderBottomWidth: 3,
    borderBottomColor: '#C8102E',
  },
  logoImage: {
    width: 52,
    height: 52,
    resizeMode: 'contain',
    marginRight: 12,
  },
  brandTitle: { color: '#FFFFFF', fontSize: 19, fontWeight: '700' },
  brandSubtitle: { color: '#E2E4E8', fontSize: 12, marginTop: 1 },
  searchBox: { padding: 12, backgroundColor: '#FFFFFF' },
  searchInput: {
    backgroundColor: '#F3F4F6',
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  filterSection: { paddingVertical: 8, paddingHorizontal: 12 },
  chip: {
    backgroundColor: '#D5D8DD',
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 16,
    marginRight: 8,
  },
  chipActive: { backgroundColor: '#C8102E' },
  chipText: { fontSize: 12, color: '#22252A', fontWeight: '600' },
  chipTextActive: { color: '#FFFFFF' },
  complexityRow: {
    flexDirection: 'row',
    justifyContent: 'space-around',
    paddingHorizontal: 12,
    paddingBottom: 8,
  },
  compTab: { paddingVertical: 5, paddingHorizontal: 10, borderRadius: 6 },
  compTabActive: { backgroundColor: '#3A3D42' },
  compTabText: { fontSize: 12, color: '#3A3D42', fontWeight: '600' },
  compTabTextActive: { color: '#FFFFFF' },
  listContent: { padding: 12 },
  card: {
    backgroundColor: '#FFFFFF',
    borderRadius: 10,
    padding: 14,
    marginBottom: 12,
    borderWidth: 1,
    borderColor: '#D5D8DD',
    borderTopWidth: 3,
    borderTopColor: '#C8102E',
  },
  cardHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    marginBottom: 6,
    gap: 8,
  },
  portalTag: { flex: 1, fontSize: 11, fontWeight: '700', color: '#3A3D42' },
  complexityTag: { fontSize: 11, fontWeight: '700', color: '#C8102E' },
  areaText: { fontSize: 11, color: '#5A5F66', fontWeight: '700', marginBottom: 4 },
  cardTitle: { fontSize: 15, fontWeight: '700', color: '#22252A', marginBottom: 6 },
  cardNotes: { fontSize: 13, color: '#374151', marginBottom: 10 },
  cardFooter: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    borderTopWidth: 1,
    borderTopColor: '#F3F4F6',
    paddingTop: 10,
  },
  pkgLabel: { fontSize: 11, color: '#5A5F66' },
  priceText: { fontSize: 15, fontWeight: '800', color: '#C8102E' },
  ctaButton: {
    backgroundColor: '#C8102E',
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 6,
  },
  ctaText: { color: '#FFFFFF', fontWeight: '700', fontSize: 12 },
});
