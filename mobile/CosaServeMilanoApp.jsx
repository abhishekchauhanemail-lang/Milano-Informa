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
import catalogData from '../data/pratiche_cosa_serve_milano.json';

const PORTALS = ['Tutti', ...catalogData.app_metadata.portals];

export default function CosaServeMilanoApp() {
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

  const handleOpenStep1And2 = (item) => {
    Alert.alert(
      `Step 1: Info Generale (${item.id})`,
      `${item.info_generica}\n\n---\nStep 2: Vuoi attivare il contatto diretto per ricevere informazioni mirate sui tuoi dettagli (${item.pacchetto}: € ${item.tariffa_base.toFixed(2)})?`,
      [
        { text: 'Chiudi', style: 'cancel' },
        { text: 'Attiva Consulenza Diretta' },
      ]
    );
  };

  return (
    <SafeAreaView style={styles.container}>
      <View style={styles.header}>
        <View style={styles.logoBadge}>
          <Text style={styles.logoC}>c</Text>
          <Text style={styles.logoTi}>ti</Text>
          <Text style={styles.logoS}>S</Text>
        </View>
        <View>
          <Text style={styles.brandTitle}>cosa serve Milano</Text>
          <Text style={styles.brandSubtitle}>
            orientamento &amp; consulenza diretta
          </Text>
        </View>
      </View>

      <View style={styles.searchBox}>
        <TextInput
          style={styles.searchInput}
          placeholder="Cosa devi fare a Milano? (dehors, evento, CILA...)"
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
              <View style={{ flex: 1, paddingRight: 8 }}>
                <Text style={styles.pkgLabel}>{item.pacchetto}</Text>
                <Text style={styles.priceText}>
                  € {item.tariffa_base.toFixed(2)}
                </Text>
              </View>
              <TouchableOpacity
                style={styles.ctaButton}
                onPress={() => handleOpenStep1And2(item)}
              >
                <Text style={styles.ctaText}>Info &amp; Consulenza</Text>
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
  logoBadge: {
    width: 44,
    height: 44,
    borderRadius: 10,
    backgroundColor: '#A6A9AE',
    borderWidth: 2,
    borderColor: '#C8102E',
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    marginRight: 12,
  },
  logoC: { color: '#3A3D42', fontSize: 18, fontWeight: '800' },
  logoTi: { color: '#FFFFFF', fontSize: 13, fontStyle: 'italic', marginHorizontal: 1 },
  logoS: { color: '#C8102E', fontSize: 18, fontWeight: '800' },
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
  },
  portalTag: { fontSize: 11, fontWeight: '700', color: '#3A3D42' },
  complexityTag: { fontSize: 11, fontWeight: '700', color: '#C8102E' },
  areaText: { fontSize: 11, color: '#C8102E', fontWeight: '700', marginBottom: 4 },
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
  priceText: { fontSize: 16, fontWeight: '800', color: '#22252A' },
  ctaButton: {
    backgroundColor: '#C8102E',
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 6,
  },
  ctaText: { color: '#FFFFFF', fontWeight: '700', fontSize: 12 },
});
