import json
import argparse
import os
from collections import defaultdict
import statistics
import pandas as pd

CVSSMETRICV40 = "cvssMetricV40"
CVSSMETRICV31 = "cvssMetricV31"
CVSSMETRICV2 = "cvssMetricV2"

CVSSMAXSCORE = 10.0
CVSSMINFREQ = 1

class CVE:
    def __init__(self,id,cvssV40,cvssV31,cvssV2,cwe):
        self.id = id
        self.cvssV40 = cvssV40
        self.cvssV31 = cvssV31
        self.cvssV2 = cvssV2
        self.cwe = cwe

    def printValues(self):
        print(f"{self.id},{self.cvssV40},{self.cvssV31},{self.cvssV2},{self.cwe}")

    def toString(self):
        return f"{self.id},{self.cvssV40},{self.cvssV31},{self.cvssV2},{self.cwe}"

class CWE:
    def __init__(self,id,cvssFreq,cvssSev,cweMitre):
        self.id = id
        self.cvssFreq = cvssFreq
        self.cvssSev = cvssSev
        self.cweMitre = cweMitre
    
    def printValues(self):
        print(f"{self.id},{self.cvssFreq},{self.cvssSev},{self.cweMitre}")
    
    def toList(self):
        return [self.id,self.cvssFreq,self.cvssSev,self.cweMitre]

#Parse CVE IDs from JSON file
def parseCveId(vulnData):
    id = vulnData.get("cve", {}).get("id", "NULL")
    return id

#Parse CVSS from JSON file
def parseCvss(vulnData, cvssVersion):
    cvssData = vulnData.get("cve", {}).get("metrics", {}).get(cvssVersion, None)
    if (cvssData != None):
        cvssBaseScore = cvssData[0].get("cvssData", {}).get("baseScore", None)
        return cvssBaseScore
    return None

# Parse CWEs from JSON file
def parseCwe(vulnData):
    cweData = vulnData.get("cve", {}).get("weaknesses", [])
    cweId = []
    if (len(cweData) > 0):
        for cweType in cweData:
            cweDescription = cweType.get("description")
            for cweValue in cweDescription:
                cweId.append(cweValue.get("value"))
    cweId = list(dict.fromkeys(cweId))
    return cweId

# Return empty appendable dict to create key value pair of CWE:List of CVEs
def createCweDict(cveDataList):
    return defaultdict(list)

# Add CVE to dict based on CWEs
def addCvetoCweDict(cweDict, cveDataList):
    for cve in cveDataList:
        for cw in cve.cwe:
            cweDict[cw].append(cve)
    return cweDict

# Return the largest count of CVEs associated with a specific CWE
def getMaxCweFreq(cweKeyList,cweDict):
    maxFreq = 1
    for cwe in cweKeyList:
        if (len(cweDict.get(cwe, [])) > maxFreq):
            maxFreq = len(cweDict.get(cwe, []))
    return maxFreq

# Return average CVSS across V40, V31, V2
def getCweSeverity(cwe,cweDict):
    cvssSevList = []
    cves = cweDict.get(cwe)
    for cve in cves:
        scores = [cve.cvssV40,cve.cvssV31,cve.cvssV2]
        cleanedScores = [score for score in scores if score != None]
        if (len(cleanedScores) > 0):
            cvssSevList.append(statistics.fmean(cleanedScores))
    if (len(cvssSevList) == 0):
        averageCvss = 0
    else:
        averageCvss = statistics.fmean(cvssSevList)
    cweSev = (averageCvss/CVSSMAXSCORE)
    return cweSev

def getCweFrequency(cwe,maxFreq,cweDict):
    freq = (len(cweDict.get(cwe)))
    cweFreq = ((freq - CVSSMINFREQ)/(maxFreq - CVSSMINFREQ))
    return cweFreq

# Calculates MITRE score of CWE (CWE frequency * CWE Severity * 100)
def getMitreScore(cweSev,cweFreq):
    cweMitreScore = cweSev*cweFreq*100
    return cweMitreScore

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('filepath', help='Path to file')
    args = parser.parse_args()

    if not os.path.exists(args.filepath):
        parser.error(f"The file {args.filepath} does not exist")

    with open(args.filepath, 'r') as file:
        fileData = json.load(file)
    
    cveDataList = []
    for vulnData in fileData["vulnerabilities"]:
        id = parseCveId(vulnData)
        cvssV40 = parseCvss(vulnData, CVSSMETRICV40)
        cvssV31 = parseCvss(vulnData, CVSSMETRICV31)
        cvssV2 = parseCvss(vulnData, CVSSMETRICV2)
        primaryCwe = parseCwe(vulnData)
        cve = CVE(id,cvssV40,cvssV31,cvssV2,primaryCwe)
        cveDataList.append(cve)

    cweDict = createCweDict(cveDataList)
    cweDict = addCvetoCweDict(cweDict, cveDataList)
    cweKeyList = list(cweDict)
    maxFreq = getMaxCweFreq(cweKeyList, cweDict)
    cweFinalData = []
    for cwe in cweKeyList:
        cweFreq = getCweFrequency(cwe,maxFreq,cweDict)
        cweSev = getCweSeverity(cwe,cweDict)
        cweMitre = getMitreScore(cweSev,cweFreq)
        newCwe = CWE(cwe,cweFreq,cweSev,cweMitre)
        cweFinalData.append(newCwe)
    
    cweFinalData2 = [cwe.toList() for cwe in cweFinalData]
   
    
    headers = ["CWE-ID","CWE FREQUENCY", "CWE SEVERITY", "CWE MITRE SCORE"]
    df = pd.DataFrame(cweFinalData2,columns=headers)
    df.to_csv("output.csv", index=False)
    
if __name__ == "__main__":
    main()